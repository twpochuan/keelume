import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,readdirSync,readFileSync,writeFileSync} from 'node:fs';
import {join,relative,dirname,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {ROOT,PIN,setup,parseFacts,hash,fileHash,save,pairKey,json,inventory,workspacePackageIdentity,
  demand,producerDirectory,withProducerReport,producerCommand} from './runner.mjs';
import {ownerIndex,projectGraph,validateInventory} from './ownership.mjs';
import {evaluateGraph,checkDeclarations} from './policy.mjs';

export function checkMetadataDeclarations(directory,buildRoot,report) {
  const execute=(program,args,options)=>producerCommand(report,program,args,options);
  const root=join(directory,'metadata');mkdirSync(root);
  writeFileSync(join(root,'Cargo.toml'),'[workspace]\nmembers=["a","b","c","d","e"]\nresolver="3"\n');
  for(const name of ['a','b','c','d','e']) {
    const dir=join(root,name);mkdirSync(dir);mkdirSync(join(dir,'src'));
    let manifest=`[package]\nname="fixture-${name}"\nversion="0.0.0"\nedition="2024"\n`;
    if(name==='a')manifest+='[dependencies]\nb_alias={package="fixture-b",path="../b",optional=true}\n[dev-dependencies]\nfixture-c={path="../c"}\n[build-dependencies]\nfixture-d={path="../d"}\n[target.\'cfg(windows)\'.dependencies]\nfixture-e={path="../e"}\n';
    writeFileSync(join(dir,'Cargo.toml'),manifest);writeFileSync(join(dir,'src/lib.rs'),'pub fn f() {}');
  }
  const target=join(buildRoot,'fixture-metadata');
  const packages=JSON.parse(execute('cargo',[`+${PIN.release}`,'metadata','--no-deps','--offline','--format-version','1'],{cwd:root,env:{CARGO_TARGET_DIR:target,CARGO_BUILD_BUILD_DIR:target},echoStdout:false}).stdout).packages;
  const allowedPackages=Object.fromEntries(packages.filter(p=>p.name!=='fixture-e').map(p=>[p.name,[]]));
  const classes=Object.fromEntries(packages.map(p=>[p.name,p.name==='fixture-e'?'test-adapter':'production']));
  const result=checkDeclarations({packages,classes,allowedPackages});
  assert.equal(result.pass,false);assert.equal(result.violations.length,4);
  assert.ok(result.violations.some(v=>v.key.includes('["normal",null,"b_alias",true]')));
  assert.ok(result.violations.some(v=>v.key.includes('["dev",null,null,false]')));
  assert.ok(result.violations.some(v=>v.key.includes('["build",null,null,false]')));
  assert.ok(result.violations.some(v=>v.key.includes('declaration-adapter-edge')&&v.key.includes('cfg(windows)')));
}

export function checkSetupRejection(mode,directory,buildRoot,report) {
  const execute=(program,args,options)=>producerCommand(report,program,args,options);
  const root=join(directory,mode),bin=join(root,'bin'),sysroot=join(root,'sysroot');mkdirSync(bin,{recursive:true});
  mkdirSync(join(sysroot,'lib/rustlib',PIN.host,'lib'),{recursive:true});writeFileSync(join(sysroot,'lib/librustc_driver.dylib'),'fixture');
  const version=`release: ${mode==='wrong-version'?'9.0.0':PIN.release}\ncommit-hash: ${PIN.commit}\nhost: ${PIN.host}`;
  // Controlled fake compiler only supplies setup facts; it must never be adopted
  // or reach a driver build. The production setup function rejects its metadata.
  writeFileSync(join(bin,'rustc'),`#!/bin/sh\ncase "$*" in *-vV*) printf '%s\\n' '${version}' ;; *) printf '%s\\n' '${sysroot}' ;; esac\n`,{mode:0o755});
  const target=join(buildRoot,'setup-negative-'+mode);
  const child=join(root,'setup.json');report.producer_reports.push(child);
  const script=`import {setup,withProducerReport} from ${JSON.stringify(join(ROOT,'tools/architecture/runner.mjs'))};withProducerReport(${JSON.stringify(child)},{kind:'setup-negative'},r=>setup(${JSON.stringify(target)},r));`;
  const result=execute('node',['--input-type=module','-e',script],{env:{PATH:bin+':'+process.env.PATH,CARGO_TARGET_DIR:target,CARGO_BUILD_BUILD_DIR:target},allowFailure:true});
  assert.notEqual(result.status,0);assert.ok(result.stderr.includes(mode==='wrong-version'?'compiler pin mismatch':'missing pinned rustc-dev'));
}

export function runCompilerFixtures(args=process.argv.slice(2)) {
demand(args.length===0||args.length===2&&args[0]==='--report','fixtures accepts only --report PATH');
const path=args[1]??join(producerDirectory(process.env.CARGO_TARGET_DIR,'architecture-fixtures-'),'summary.json');
const directory=dirname(path);
withProducerReport(path,{kind:'compiler-fixtures',directory,cases:0,outcomes:[]},report=>{
const execute=(program,args,options)=>producerCommand(report,program,args,options);
const tool=setup(process.env.CARGO_TARGET_DIR,report,directory);
const fixtures=join(ROOT,'tools/architecture/fixtures');
const producer=join(directory,'libproducer.dylib');
execute(tool.compiler,['--edition=2024','--crate-name','producer','--crate-type','proc-macro',join(fixtures,'producer.rs'),'-o',producer]);
function check(label,fn){fn();report.cases++;report.outcomes.push(label);}
const relocatedMetadata=root=>({packages:[{id:'path+file://'+root+'/crates/p#1.0.0',name:'p',version:'1.0.0',source:null,manifest_path:root+'/crates/p/Cargo.toml',features:{},
  targets:[{kind:['lib'],name:'p',src_path:root+'/crates/p/src/lib.rs',test:true,doctest:true}]}]});
const firstInventory=inventory(relocatedMetadata('/fixture-one'),'/fixture-one');
const relocationRules={schema_version:1,targets:firstInventory.map(t=>({...t,disposition:'analyze'})),configurations:[]};
check('same workspace identity survives checkout relocation',()=>{
  const moved=inventory(relocatedMetadata('/fixture-two'),'/fixture-two');
  assert.deepEqual(moved,firstInventory);validateInventory(moved,relocationRules);
});
for(const field of ['name','version','manifest_path'])check('real package '+field+' drift still rejects',()=>{
  const meta=relocatedMetadata('/fixture-two');
  meta.packages[0][field]=field==='manifest_path'?'/fixture-two/other/Cargo.toml':'changed';
  assert.throws(()=>validateInventory(inventory(meta,'/fixture-two'),relocationRules));
});
check('external local manifest cannot become a workspace member',()=>{
  const pkg=relocatedMetadata('/outside').packages[0];
  assert.throws(()=>workspacePackageIdentity(pkg,'/fixture-two'),/not a local workspace member/);
});
function compile(source,extra=[],label='case',env={}) {
  const output=mkdtempSync(join(directory,label+'-'));
  const args=[source,'--crate-name','probe','--edition=2024','--emit=metadata','--target',PIN.host,'--sysroot',tool.sysroot,'--extern','producer='+producer,'-o',join(output,'probe.rmeta'),...extra];
  if(!extra.includes('--test')&&!extra.includes('--crate-type'))args.push('--crate-type','lib');
  const result=execute(tool.driver,args,{env:{KEELUME_ARCH_OUTPUT:output,KEELUME_ARCH_RUN:label,KEELUME_ARCH_SOURCE:fileHash(source),KEELUME_ARCH_RULES:'fixture',
    CARGO_PKG_NAME:'fixture',CARGO_PKG_VERSION:'0.0.0',CARGO_MANIFEST_PATH:join(dirname(source),'Cargo.toml'),CARGO_MANIFEST_DIR:dirname(source),...env},allowFailure:true,log:join(output,'compile')});
  const facts=readdirSync(output).filter(n=>n.endsWith('.facts')).map(n=>join(output,n));
  report.original_paths.push(...facts);
  return {result,facts,record:result.status===0?parseFacts(facts[0]):null};
}
function fixtureRules(record,units=['a','b','c']) {
  const target={id:'fixture/lib/probe',package:'fixture',package_id:'fixture@0.0.0',package_version:'0.0.0',manifest:relative(ROOT,join(dirname(record.src),'Cargo.toml')),
    kind:'lib',name:'probe',crate_name:'probe',src:relative(ROOT,record.src),test:true,doctest:false,features:{},disposition:'analyze'};
  target.owners=[{id:'root',prefix:'probe',root_only:true,class:'production'},...units.map(u=>({id:u,prefix:'probe::'+u,root_only:false,class:'production'}))];
  target.modules=record.modules.map(module=>{
    const matches=target.owners.filter(o=>module===o.prefix||(!o.root_only&&module.startsWith(o.prefix+'::'))).sort((a,b)=>b.prefix.length-a.prefix.length);
    assert.ok(matches.length,'fixture unit mapping '+module);return {module,owner:matches[0].id};
  });
  return {schema_version:1,compiler:PIN,targets:[target],cfg_sets:[{id:'fixture',cfg:record.cfg}],configurations:[{id:pairKey(target,record.test,record.profile),target:target.id,test:record.test,profile:record.profile,debug_assertions:record.debug_assertions,cfg_set:'fixture',features:record.features,required:true,modules:record.modules}],allowedPackages:{fixture:[]},forbiddenOwnerEdges:[],debt:{violations:[]}};
}
function graph(record,rules=fixtureRules(record)){return projectGraph([record],rules);}
function cli(payload,label) {
  const path=join(directory,label+'.json');save(path,payload);
  report.original_paths.push(path);
  return execute('node',[join(ROOT,'tools/architecture/check.mjs'),'validate-fixture',path],{allowFailure:true});
}
const specs=[
 ['dag',[],['a>b'],false],['direct_cycle',[],['a>b','b>a'],true],['three_cycle',[],['a>b','b>c','c>a'],true],
 ['local_macro',[],['a>b','b>a'],true],['proc_macro',[],['a>b','b>a'],true],['generated_module',[],['a>b','b>a'],true],
 ['reexport',[],['a>b'],false],['alias',[],['a>b'],false],['signature',[],['a>b'],false],
 ['associated',[],['a>b','a>c','c>b'],false],['method',[],['a>b','a>c','b>a','c>b'],true],['field',[],['a>b','a>c','c>b'],false],
 ['trait_call',[],['a>b'],false],['test_only',[],['b>a'],false],['test_only',['--test'],['a>b','b>a'],true],
 ['cfg_feature',[],['a>b'],false],['cfg_feature',['--cfg','feature="extra"'],['a>b','b>a'],true],
 ['internal_unit',[],[],false],['file_backed',[],['a>b'],false],['corrupt',[],null,null],['empty',[],null,null],
];
const records=new Map();
for(const [name,extra,expected,cycle] of specs) {
  const built=compile(join(fixtures,name+'.rs'),extra,name);records.set(name+(extra.length?'_enabled':''),built);
  check('compiler qualification '+name+extra.join(' '),()=>{
    if(name==='corrupt'){assert.notEqual(built.result.status,0);assert.throws(()=>parseFacts(built.facts[0]));return;}
    assert.equal(built.result.status,0,built.result.stderr);
    const record=built.record;
    if(name==='empty'){assert.ok(!record.modules.includes('probe::a'));return;}
    // Fixture-specific feature configurations are explicitly bound in rules.
    const projected=graph(record);
    const edges=projected.edges.filter(e=>e.from!=='root'&&e.to!=='root').map(e=>e.from+'>'+e.to).sort();
    assert.deepEqual(edges,expected.sort());
    assert.equal(evaluateGraph({...projected,allowedPackages:{fixture:[]}}).sccs.length>0,cycle);
    if(['local_macro','proc_macro','generated_module'].includes(name))assert.ok(record.edges.some(e=>e.from==='probe::a'&&e.to==='probe::b'&&e.target==='probe::b::sink'&&e.expanded));
  });
}
const dag=records.get('dag').record,dagRules=fixtureRules(dag);
const originSource=join(ROOT,'tools/architecture/fixtures/test_harness_origin.rs');
const originRecords=[];
for(const macro of [false,true])for(const test of [false,true])for(const profile of ['debug','release']) {
  const label=`origin-${macro?'macro':'ordinary'}-${test?'test':'normal'}-${profile}`;
  const args=['--crate-type','bin','-C',`debug-assertions=${profile==='debug'?'yes':'no'}`,'-C',`opt-level=${profile==='debug'?0:3}`,
    ...(macro?['--cfg','user_macro']:[]),...(test?['--test']:[])];
  const built=compile(originSource,args,label);
  check(label+' compiler provenance and full graph projection',()=>{
    assert.equal(built.result.status,0,built.result.stderr);
    const r=built.record;originRecords.push(r);
    assert.equal(r.test,test);assert.equal(r.profile,profile);
    const ordinary=r.definitions.find(d=>d.definition==='probe::main');
    assert.equal(ordinary.origin,macro?'macro':'root');
    assert.equal(r.definitions.find(d=>d.definition==='probe::ordinary_root').origin,'root');
    const harness=r.definitions.filter(d=>d.origin==='ast-pass-test-harness'&&d.kind==='Fn');
    assert.equal(harness.length,test?1:0);
    for(const d of harness){assert.equal(d.kind,'Fn');assert.equal(d.module,'probe');assert.notEqual(d.definition,ordinary.definition);}
    const rules=fixtureRules(r,test?['production','tests']:['production']);
    if(test)rules.targets[0].owners.find(o=>o.id==='tests').class='test-adapter';
    const baseline=graph(r,rules),before=structuredClone(r);
    rules.targets[0].definition_owners=[{id:'harness',class:'test-adapter',origin:'ast-pass-test-harness'}];
    rules.configurations[0].definition_owners=harness.map(d=>({definition:d.definition,owner:'harness'}));
    const projected=graph(r,rules);
    assert.deepEqual(r,before,'projection preserves all raw facts/configuration/identities');
    assert.deepEqual(projected.observations.map(o=>[o.id,o.modules,o.references]),baseline.observations.map(o=>[o.id,o.modules,o.references]));
    assert.equal(projected.nodes.find(n=>n.id==='root').class,'production');
    assert.ok(projected.edges.some(e=>e.from==='root'&&e.to==='production'));
    if(test) {
      assert.ok(r.definitions.some(d=>d.origin==='ast-pass-test-harness'&&d.kind==='ExternCrate'),'compiler-generated extern crate remains outside the function projection');
      assert.ok(!projected.observations[0].definition_owners.some(e=>r.definitions.find(d=>d.definition===e.definition).kind!=='Fn'));
      assert.ok(r.edges.some(e=>e.source===harness[0].definition&&e.to==='probe::tests'));
      assert.ok(r.edges.some(e=>e.source===ordinary.definition&&e.to==='probe::tests'&&(!macro||e.expanded)));
      assert.ok(projected.edges.some(e=>e.from==='harness'&&e.to==='tests'));
      assert.ok(projected.edges.some(e=>e.from==='root'&&e.to==='tests'));
      assert.ok(evaluateGraph({...projected,allowedPackages:{fixture:[]}}).violations.some(v=>v.from==='root'&&v.to==='tests'&&v.kind==='adapter-edge'));
      // Every local harness reference is projected, without selecting a
      // destination or erasing the underlying six-field compiler fact.
      for(const ref of r.edges.filter(e=>e.source===harness[0].definition&&e.local)) {
        const to=ref.target===harness[0].definition?'harness':ownerIndex(rules.targets[0]).modules.get(ref.to);
        if(to!=='harness')assert.ok(projected.edges.some(e=>e.from==='harness'&&e.to===to));
      }
    } else assert.ok(!projected.edges.some(e=>e.from==='harness'));
    const path=join(dirname(r.path),'projection.json');
    save(path,{record:r,rules,baseline,projected});report.original_paths.push(path);
  });
}
const origin=originRecords.find(r=>r.test&&r.profile==='debug'&&r.cfg.some(([k])=>k==='user_macro'));
const originRules=fixtureRules(origin,['production','tests']);
originRules.targets[0].owners.find(o=>o.id==='tests').class='test-adapter';
originRules.targets[0].definition_owners=[{id:'harness',class:'test-adapter',origin:'ast-pass-test-harness'}];
originRules.configurations[0].definition_owners=origin.definitions.filter(d=>d.origin==='ast-pass-test-harness'&&d.kind==='Fn').map(d=>({definition:d.definition,owner:'harness'}));
for(const [label,mutate] of [
  ['missing schema',r=>delete r.origin_schema],['unknown schema',r=>r.origin_schema=2],
  ['missing definitions',r=>delete r.definitions],['partial origins',r=>r.definitions.pop()],
  ['wrong definition count',r=>r.definition_count++],['missing raw edge',r=>r.edges.pop()],
  ['duplicate definition',r=>{r.definitions.push({...r.definitions[0]});r.definition_count++;}],
  ['conflicting origin',r=>{r.definitions.push({...r.definitions[0],origin:'macro'});r.definition_count++;}],
  ['unknown origin',r=>r.definitions[0].origin='expanded'],
  ['wrong definition identity',r=>r.definitions.find(d=>d.origin==='ast-pass-test-harness'&&d.kind==='Fn').definition='probe::absent'],
  ['wrong lexical module',r=>r.definitions.find(d=>d.origin==='ast-pass-test-harness'&&d.kind==='Fn').module='probe::tests'],
  ['wrong harness kind',r=>r.definitions.find(d=>d.origin==='ast-pass-test-harness'&&d.kind==='Fn').kind='Const'],
  ['wrong harness cfg',r=>r.test=false],
])check('origin projection rejects '+label,()=>{
  const record=structuredClone(origin);mutate(record);assert.throws(()=>graph(record,originRules));
});
for(const [label,mutate] of [
  ['missing configuration inventory',r=>delete r.configurations[0].definition_owners],
  ['missing harness mapping',r=>r.configurations[0].definition_owners=[]],
  ['ordinary definition mapping',r=>r.configurations[0].definition_owners[0].definition='probe::main'],
  ['wrong definition mapping',r=>r.configurations[0].definition_owners[0].definition='probe::absent'],
  ['duplicate mapping',r=>r.configurations[0].definition_owners.push({...r.configurations[0].definition_owners[0]})],
  ['module owner overlap',r=>r.targets[0].definition_owners[0].id='root'],
  ['fake lexical prefix',r=>r.targets[0].definition_owners[0].prefix='probe'],
  ['non-function compiler origin',r=>r.configurations[0].definition_owners[0].definition=origin.definitions.find(d=>d.origin==='ast-pass-test-harness'&&d.kind==='ExternCrate').definition],
  ['cross-target owner overlap',r=>r.targets.push({...r.targets[0],id:'other/lib/probe',definition_owners:[],owners:[{id:'harness',prefix:'probe',class:'production'}],modules:[{module:'probe',owner:'harness'}]})],
])check('origin rule rejects '+label,()=>{
  const rules=structuredClone(originRules);mutate(rules);assert.throws(()=>graph(origin,rules));
});
const transport=readFileSync(origin.path,'utf8').trimEnd().split('\n');
const encode=(kind,values)=>[kind,...values.map(v=>Buffer.from(v).toString('hex'))].join('\t');
for(const [label,mutate] of [
  ['old six-field facts',ls=>ls.filter(l=>!l.startsWith('ORIGIN_SCHEMA\t')&&!l.startsWith('DEFINITION')&&!l.startsWith('EDGE_COUNT\t'))],
  ['missing one origin',ls=>{ls.splice(ls.findIndex(l=>l.startsWith('DEFINITION\t')),1);return ls;}],
  ['mixed schema',ls=>[...ls,encode('ORIGIN_SCHEMA',['2'])]],
  ['conflicting definition',ls=>[...ls,ls.find(l=>l.startsWith('DEFINITION\t'))]],
  ['malformed definition arity',ls=>ls.map(l=>l.startsWith('DEFINITION\t')?l+'\t00':l)],
  ['malformed reference arity',ls=>ls.map(l=>l.startsWith('EDGE\t')?l+'\t00':l)],
  ['malformed origin enum',ls=>ls.map(l=>l.startsWith('DEFINITION\t')?l.split('\t').slice(0,-1).concat(Buffer.from('expanded').toString('hex')).join('\t'):l)],
])check('origin transport rejects '+label,()=>{
  const path=join(directory,'origin-'+label.replaceAll(' ','-')+'.facts');
  writeFileSync(path,mutate([...transport]).join('\n')+'\n');report.original_paths.push(path);assert.throws(()=>parseFacts(path));
});
const concrete=compile(join(ROOT,'tools/architecture/fixtures/concrete_trait.rs'),[],'concrete-trait').record;
for(const name of ['entry','method','function_item'])check('concrete trait '+name+' retains implementation and declaration owners',()=>{
  for(const owner of ['b','c'])assert.ok(concrete.edges.some(e=>e.source==='probe::a::'+name&&e.to==='probe::'+owner),name+' -> '+owner);
});
check('concrete trait implementation closes cycle and exits nonzero',()=>{
  assert.ok(graph(concrete).edges.some(e=>e.from==='a'&&e.to==='c'));
  assert.notEqual(cli({results:[concrete],rules:fixtureRules(concrete)},'concrete-trait-cycle').status,0);
});
const cfgSource=join(ROOT,'tools/architecture/fixtures/cfg_bypass.rs');
const cfgDefault=compile(cfgSource,[],'cfg-default').record,cfgRules=fixtureRules(cfgDefault);
check('default cfg witness really has both cycle edges',()=>{
  assert.deepEqual(graph(cfgDefault).edges.map(e=>e.from+'>'+e.to).sort(),['a>b','b>a']);
  assert.notEqual(cli({results:[cfgDefault],rules:cfgRules},'cfg-default-cycle').status,0);
});
for(const [label,args] of [
  ['joined-feature',['--cfg=feature="bypass"']],['separated-feature',['--cfg','feature="bypass"']],
  ['joined-custom',['--cfg=bypass']],['separated-custom',['--cfg','bypass']],
])check(label+' cannot reuse default cfg declaration',()=>{
  const record=compile(cfgSource,args,label).record;
  assert.ok(!record.edges.some(e=>e.from==='probe::a'&&e.to==='probe::b'),'compiler must actually erase the edge');
  assert.notDeepEqual(record.cfg,cfgDefault.cfg);
  assert.throws(()=>graph(record,cfgRules),/configuration|cfg mismatch/);
  assert.notEqual(cli({results:[record],rules:cfgRules},label+'-gate').status,0);
});
check('old facts without full compiler cfg cannot become current proof',()=>{
  const path=join(directory,'missing-cfg.facts');
  writeFileSync(path,readFileSync(dag.path,'utf8').split('\n').filter(l=>!l.startsWith('CFG')).join('\n'));
  report.original_paths.push(path);
  assert.throws(()=>parseFacts(path),/CFG_COUNT|compiler cfg facts/);
  const record=structuredClone(dag);delete record.cfg;
  assert.throws(()=>graph(record,dagRules),/compiler cfg mismatch/);
});
for(const [label,mutate] of [
  ['missing cfg set',r=>r.cfg_sets=[]],
  ['duplicate cfg set',r=>r.cfg_sets.push(structuredClone(r.cfg_sets[0]))],
  ['changed full builtin cfg',r=>r.cfg_sets[0].cfg=r.cfg_sets[0].cfg.filter(([key])=>key!=='target_os')],
])check(label+' fails closed',()=>{
  const rules=structuredClone(dagRules);mutate(rules);
  assert.throws(()=>graph(dag,rules),/compiler cfg/);
});
check('valid DAG pipeline exits zero',()=>assert.equal(cli({results:[dag],rules:dagRules},'valid').status,0));
check('reverse allowlist fixture refuses edge',()=>{
  const rules=structuredClone(dagRules);rules.forbiddenOwnerEdges=[{from:'a',to:'b'}];assert.notEqual(cli({results:[dag],rules},'forbidden').status,0);
});
check('cycle remains invalid with both directions allowed',()=>{
  const r=records.get('local_macro').record;assert.notEqual(cli({results:[r],rules:fixtureRules(r)},'cycle').status,0);
});
check('empty input fails required module coverage',()=>assert.notEqual(cli({results:[records.get('empty').record],rules:dagRules},'empty').status,0));
check('compiler failure is not a coverage receipt',()=>assert.notEqual(cli({results:[],rules:dagRules},'compiler-failure').status,0));

const internal=records.get('internal_unit').record;
check('same owner internal recursion is permitted',()=>assert.equal(cli({results:[internal],rules:fixtureRules(internal)},'one-owner').status,0));
check('a/root plus nested x y does not hide cycle',()=>assert.notEqual(cli({results:[internal],rules:fixtureRules(internal,['a','a::x','a::y','b'])},'nested-owners').status,0));
check('duplicate owner rule fails independently of debt',()=>{
  const rules=structuredClone(dagRules);rules.targets[0].owners.push({...rules.targets[0].owners[0],id:'duplicate'});assert.notEqual(cli({results:[dag],rules},'duplicate-owner').status,0);
});
check('unmapped local endpoint fails',()=>{
  const r=structuredClone(dag);r.edges[0].to='probe::unknown';r.edges[0].local=true;assert.notEqual(cli({results:[r],rules:dagRules},'unmapped').status,0);
});
for(const [label,mutate] of [
 ['cargo-success-zero-invocations',p=>p.results=[]],['missing-target',p=>p.rules.configurations.push({...p.rules.configurations[0],id:'missing'})],
 ['missing-module',p=>p.results[0].modules=p.results[0].modules.filter(n=>n!=='probe::a')],['unfinished',p=>p.results[0].complete=false],
 ['wrong-target',p=>p.results[0].triple='other'],['wrong-package',p=>p.results[0].cargo.CARGO_PKG_VERSION='9'],['wrong-source',p=>p.results[0].source='stale'],
 ['wrong-config',p=>p.results[0].rules='stale'],['wrong-candidate',p=>p.results[0].nonce='stale']]) {
  check(label+' nonzero exit',()=>{
    const payload={results:[structuredClone(dag)],rules:structuredClone(dagRules),binding:{nonce:dag.nonce,source:dag.source,rulesDigest:dag.rules}};
    mutate(payload);assert.notEqual(cli(payload,label).status,0);
  });
}
for(const marker of ['LATE_PASS_FINISHED','COMPILER_FINISHED']) check('missing '+marker+' exits nonzero',()=>{
  const path=join(directory,marker+'.facts');writeFileSync(path,readFileSync(dag.path,'utf8').split('\n').filter(l=>l!==marker).join('\n'));
  report.original_paths.push(path);
  assert.notEqual(execute('node',[join(ROOT,'tools/architecture/check.mjs'),'validate-facts',path],{allowFailure:true}).status,0);
});

const nested=compile(join(ROOT,'tools/architecture/fixtures/nested_macro.rs'),['--cfg','feature="cycle"'],'nested-macro').record;
const nestedRules=fixtureRules(nested,['a','a::x','a::y']);
check('macro + nested owner + required cfg rejects cycle',()=>assert.notEqual(cli({results:[nested],rules:nestedRules},'nested-macro-policy').status,0));
check('missing macro cfg result remains incomplete',()=>assert.notEqual(cli({results:[],rules:nestedRules},'nested-macro-missing').status,0));
check('explicit legal single-owner macro fixture passes',()=>assert.equal(cli({results:[nested],rules:fixtureRules(nested,['a'])},'nested-macro-one-owner').status,0));
const impl=compile(join(ROOT,'tools/architecture/fixtures/impl_owner.rs'),[],'impl-owner').record;
check('impl definition uses lexical module instead of pretty self type',()=>{
  assert.ok(impl.edges.some(e=>e.from==='probe::behavior'&&e.to==='probe::dependency'&&e.source.startsWith('probe::behavior::{impl#')));
});
const provenance=compile(join(ROOT,'tools/architecture/fixtures/provenance.rs'),[],'provenance',{KEELUME_FIXTURE_VALUE:'actual-compile-environment'}).record;
check('actual env macro value is hashed',()=>assert.ok(provenance.environment_inputs.some(e=>e.key==='KEELUME_FIXTURE_VALUE'&&e.value_hash===hash('actual-compile-environment'))));
check('include bytes is in compiler input provenance',()=>assert.ok(provenance.inputs.some(i=>i.path.endsWith('/payload.txt')&&i.digest===fileHash(i.path))));
check('changed included input refuses old compiler receipt',()=>{
  const root=join(directory,'mutable-input');mkdirSync(root);
  const source=join(root,'lib.rs'),input=join(root,'data.txt');
  writeFileSync(source,'pub const DATA: &[u8] = include_bytes!("data.txt");');writeFileSync(input,'before');
  const built=compile(source,[],'input-mutation');assert.equal(built.result.status,0);
  writeFileSync(input,'after');assert.throws(()=>parseFacts(built.facts[0]),/input digest mismatch/);
});
check('changed source refuses old compiler receipt',()=>{
  const root=join(directory,'mutable-source');mkdirSync(root);
  const source=join(root,'lib.rs');writeFileSync(source,'pub fn before() {}');
  const built=compile(source,[],'source-mutation');assert.equal(built.result.status,0);
  writeFileSync(source,'pub fn after() {}');assert.throws(()=>parseFacts(built.facts[0]),/input digest mismatch/);
});
check('actual Cargo metadata preserves all declaration variants and adapter direction',()=>
  checkMetadataDeclarations(directory,tool.external,report));
check('analyzed product refuses inherited bootstrap',()=>{
  const output=join(directory,'bootstrap');mkdirSync(output);
  const result=execute(tool.driver,[join(fixtures,'dag.rs'),'--crate-name','probe','--crate-type','lib','--emit=metadata','-o',join(output,'probe.rmeta')],{
    env:{RUSTC_BOOTSTRAP:'1',KEELUME_ARCH_OUTPUT:output,KEELUME_ARCH_RUN:'bootstrap',KEELUME_ARCH_SOURCE:'fixture',KEELUME_ARCH_RULES:'fixture'},allowFailure:true});
  assert.notEqual(result.status,0);assert.ok(result.stderr.includes('inherited RUSTC_BOOTSTRAP'));
});
for(const mode of ['wrong-version','missing-rustc-dev']) check('setup rejects '+mode,()=>
  checkSetupRejection(mode,directory,tool.external,report));
Object.assign(report,{driver_digest:tool.driver_digest,compiler:PIN});
});
console.log(JSON.stringify({pass:true,cases:json(path).cases,report:path}));

}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url))runCompilerFixtures();
