import test from 'node:test';
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {mkdtempSync,mkdirSync,readFileSync,writeFileSync,copyFileSync,existsSync,statSync,symlinkSync,unlinkSync,realpathSync,chmodSync,readdirSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {tmpdir} from 'node:os';
import {ROOT,PIN,execute,prepareRunnerOutput,assertRunnerBuildPath,assertRunnerRunPath,sourceIdentity,
  observeVerificationReports,hash,save,withProducerReport,producerCommand,producerOriginals} from './runner.mjs';
import {assessVerificationRepeat} from './verification.mjs';

// The invoking qualification selects a durable external TMPDIR before these
// Git fixtures are initialized. This does not relocate an existing project.
function copiedRunner() {
  const parent=realpathSync(mkdtempSync(join(tmpdir(),'keelume-output-consumer-'))),root=join(parent,'project');
  for(const path of ['tools/architecture','architecture','docs'])mkdirSync(join(root,path),{recursive:true});
  for(const name of ['check.mjs','runner.mjs','retention.mjs','verification.mjs','installed-binary.mjs','ownership.mjs','policy.mjs','fixtures.mjs'])
    copyFileSync(join(ROOT,'tools/architecture',name),join(root,'tools/architecture',name));
  copyFileSync(join(ROOT,'architecture/rules.json'),join(root,'architecture/rules.json'));
  save(join(root,'tools/architecture/verification.json'),{schema_version:1,
    components:[{id:'input',paths:[{kind:'directory',path:'docs'}],owners:[],consumers:[],quick:['format'],affected:[]}],
    witnesses:[{id:'format',kind:'command',command:'format',prerequisites:['compiler']}],full:['format']});
  writeFileSync(join(root,'docs/input.md'),'# Before\n');
  const git=(...args)=>execute('git',args,{cwd:root}).stdout.trim();
  git('init','-q');git('config','user.name','Runner fixture');git('config','user.email','fixture@example.invalid');
  git('config','core.excludesFile','/dev/null');git('add','.');git('commit','-qm','source');
  const base=git('rev-parse','HEAD');writeFileSync(join(root,'docs/input.md'),'# Changed\n');
  return {parent,root,base,git};
}

test('managed private selection precedes the first Cargo and preserves inspect and external override',()=>{
  const {parent,root,base}=copiedRunner(),bin=join(parent,'bin'),marker=join(parent,'cargo-observation.json');
  mkdirSync(bin);
  const script=[
    '#!'+process.execPath,
    "const fs=require('node:fs'),p=require('node:path');",
    'const root='+JSON.stringify(root)+',marker='+JSON.stringify(marker)+';',
    "const run=p.join(root,'.keelume-local/runner'),build=p.join(run,'build');",
    "if(!process.env.CARGO_TARGET_DIR.startsWith(build+'/installed-product-')||process.env.CARGO_BUILD_BUILD_DIR!==process.env.CARGO_TARGET_DIR)process.exit(8);",
    "if(fs.readFileSync(p.join(root,'.keelume-local/.gitignore'),'utf8')!=='*\\n')process.exit(9);",
    "for(const name of [p.join(root,'.keelume-local'),run,build])if((fs.statSync(name).mode&511)!==448)process.exit(10);",
    "const dirs=fs.readdirSync(p.join(run,'verification-runs'));const report=JSON.parse(fs.readFileSync(p.join(run,'verification-runs',dirs.at(-1),'verification.json')));",
    "if(!report.source?.digest||report.source.files.some(([name])=>name.startsWith('.keelume-local/')))process.exit(11);",
    "fs.writeFileSync(marker,JSON.stringify({args:process.argv.slice(2),target:process.env.CARGO_TARGET_DIR,source:report.source}));",
    "process.stdout.write('FIRST_CARGO_STDOUT\\n');process.stderr.write('FIRST_CARGO_STDERR\\n');",
    "process.exit(fs.existsSync(marker+'.fail')?7:0);",
  ].join('\n');
  writeFileSync(join(bin,'cargo'),script,{mode:0o700});
  const run=(profile,extra=[],overrides={})=>execute(process.execPath,[join(root,'tools/architecture/check.mjs'),'check',profile,'--base',base,...extra],
    {cwd:root,env:{CARGO_TARGET_DIR:null,CARGO_BUILD_BUILD_DIR:null,PATH:bin+':'+process.env.PATH,...overrides},allowFailure:true});
  const inspect=run('quick',['--inspect']);assert.equal(inspect.status,0,inspect.stderr);
  assert.equal(existsSync(join(root,'.keelume-local')),false);assert.equal(existsSync(marker),false);
  for(const env of [{CARGO_TARGET_DIR:''},{CARGO_TARGET_DIR:join(root,'other')},
    {CARGO_BUILD_BUILD_DIR:join(parent,'conflict')},{CARGO_TARGET_DIR:join(root,'.git/output')}]) {
    assert.notEqual(run('quick',[],env).status,0);assert.equal(existsSync(marker),false);
    assert.equal(existsSync(join(root,'.keelume-local')),false);
  }
  const result=run('full');assert.equal(result.status,0,result.stderr);
  const summary=JSON.parse(result.stdout.trim().split('\n').at(-1)),report=JSON.parse(readFileSync(summary.report));
  const observed=JSON.parse(readFileSync(marker));
  assert.deepEqual(observed.args,['+1.97.1','fmt','--all','--check']);
  assert.equal(observed.source.digest,report.source.digest);assert.equal(report.source.digest,sourceIdentity(root).digest);
  assert.equal(report.output.buildRoot,join(root,'.keelume-local/runner/build'));
  assert.equal(report.output.runRoot,join(root,'.keelume-local/runner'));
  assert.equal(existsSync(join(root,'target')),false);
  const repeat=run('full');assert.notEqual(repeat.status,0);
  const readSummary=result=>JSON.parse(result.stdout.trim().split('\n').at(-1));
  const refusal=readSummary(repeat),signal=refusal.repeat.rework_signal;
  assert.equal(refusal.repeat.result_history.status,'available');
  assert.equal(signal.original_result.report_digest,hash(readFileSync(summary.report)));
  assert.equal(signal.original_result.result_digest,report.result_record.digest);
  assert.equal(readSummary(run('full')).repeat.rework_signal.signal_id,signal.signal_id);
  assert.equal(refusal.rework,null); // This copied runner has no initialized Project.
  const unchanged=sourceIdentity(root).digest;writeFileSync(join(report.output.runRoot,'ignored.raw'),'ignored');
  assert.equal(sourceIdentity(root).digest,unchanged);
  execute('git',['add','-f','.keelume-local/runner/ignored.raw'],{cwd:root});
  assert.notEqual(sourceIdentity(root).digest,unchanged);
  execute('git',['reset','-q','--','.keelume-local/runner/ignored.raw'],{cwd:root});
  // Only disposable test copies lose raw. The genuine source result is untouched.
  const history=join(parent,'history');mkdirSync(history);
  const clone=(original,name)=>{
    const directory=join(history,name);mkdirSync(directory);
    const value=structuredClone(original);
    value.raw_artifacts=value.raw_artifacts.map((raw,index)=>{const path=join(directory,index+'.raw');copyFileSync(raw.path,path);return {...raw,path};});
    save(join(directory,'verification.json'),value);return value;
  };
  const copy=clone(report,'success'),original=copy.raw_artifacts[0];
  assert.equal(observeVerificationReports(history)[0].raw_availability.status,'available');
  const captured=report.steps.flatMap(step=>Object.values(step.captured_streams??{}))[0];
  assert(captured);
  const unavailable=join(parent,'unavailable-producer','retention.control');
  assert.equal(existsSync(unavailable),false);
  const detached={...copy,input_generation:{...copy.input_generation,path:unavailable}};
  save(join(history,'success/verification.json'),detached);
  const independent=observeVerificationReports(history)[0];
  assert.equal(independent.raw_availability.status,'available');assert.equal(independent.verified,true);
  const borrowed={...detached,raw_artifacts:[...copy.raw_artifacts,{path:captured.path,digest:captured.digest,bytes:captured.bytes}]};
  save(join(history,'success/verification.json'),borrowed);
  const mixed=observeVerificationReports(history)[0];
  assert.equal(mixed.result_status,'completed');assert.equal(mixed.verified,true);
  assert.equal(mixed.raw_availability.observations.find(row=>row.path===original.path).status,'available');
  assert.equal(mixed.raw_availability.observations.find(row=>row.path===captured.path).status,'unknown');
  save(join(history,'success/verification.json'),copy);
  unlinkSync(original.path);
  const missing=observeVerificationReports(history)[0];
  assert.equal(missing.result_status,'completed');assert.equal(missing.verified,true);
  assert.equal(missing.raw_availability.status,'missing');assert.equal(assessVerificationRepeat(report.basis,[missing]).allowed,false);
  writeFileSync(copy.raw_artifacts[1].path,'changed raw bytes');
  const drifted=observeVerificationReports(history)[0];assert.equal(drifted.raw_availability.status,'drifted');
  assert.equal(drifted.result_status,'completed');assert.equal(drifted.verified,true);
  const changed=structuredClone(copy);changed.result_record.status='failed';save(join(history,'success/verification.json'),changed);
  assert.equal(observeVerificationReports(history)[0].verified,false);
  save(join(history,'success/verification.json'),copy);
  writeFileSync(marker+'.fail','fail');
  const failed=run('quick');assert.notEqual(failed.status,0);
  const failedReport=JSON.parse(readFileSync(JSON.parse(failed.stdout.trim().split('\n').at(-1)).report));
  const failedCopy=clone(failedReport,'failure');unlinkSync(failedCopy.raw_artifacts[0].path);
  const failedObservation=observeVerificationReports(history).find(row=>row.result_status==='failed');
  assert(failedObservation);assert.equal(failedObservation.report.pass,false);assert.equal(failedObservation.raw_availability.status,'missing');
  const external=join(parent,'external');
  const selected=prepareRunnerOutput({CARGO_TARGET_DIR:external,CARGO_BUILD_BUILD_DIR:external},root);
  assert.equal(selected.buildRoot,external);assert.equal(selected.runRoot,external);
});

test('output selection refuses ignore conflicts, redirects and nested repositories without replacing material',()=>{
  const {parent,root}=copiedRunner(),privateRoot=join(root,'.keelume-local');
  mkdirSync(privateRoot,{mode:0o700});writeFileSync(join(privateRoot,'.gitignore'),'user content\n',{mode:0o600});
  assert.throws(()=>prepareRunnerOutput({},root));assert.equal(readFileSync(join(privateRoot,'.gitignore'),'utf8'),'user content\n');
  assert.equal(existsSync(join(privateRoot,'runner')),false);
  unlinkSync(join(privateRoot,'.gitignore'));
  const target=join(parent,'ignore');writeFileSync(target,'*\n',{mode:0o600});symlinkSync(target,join(privateRoot,'.gitignore'));
  assert.throws(()=>prepareRunnerOutput({},root));assert.equal(readFileSync(target,'utf8'),'*\n');
  unlinkSync(join(privateRoot,'.gitignore'));writeFileSync(join(privateRoot,'.gitignore'),'*\n',{mode:0o600});
  chmodSync(privateRoot,0o755);assert.throws(()=>prepareRunnerOutput({},root));
  assert.equal(existsSync(join(privateRoot,'runner')),false);chmodSync(privateRoot,0o700);
  mkdirSync(join(privateRoot,'.git'));assert.throws(()=>prepareRunnerOutput({},root));
  assert.equal(existsSync(join(privateRoot,'runner')),false);
  const redirect=join(parent,'redirect');symlinkSync(dirname(root),redirect);
  assert.throws(()=>prepareRunnerOutput({CARGO_TARGET_DIR:join(redirect,'new-output')},root));
  assert.equal(existsSync(join(parent,'new-output')),false);
});

for(const echoStdout of [true,false])test('streamed originals and live stderr survive stdout echo '+echoStdout,async()=>{
  const root=realpathSync(mkdtempSync(join(tmpdir(),'keelume-streaming-'))),gate=join(root,'continue'),log=join(root,'native');
  const target="const fs=require('node:fs');process.stdout.write('EARLY_FAILURE\\n');process.stderr.write('EARLY_STDERR\\n');const timer=setInterval(()=>{if(fs.existsSync("+JSON.stringify(gate)+")){clearInterval(timer);process.stdout.write('FINAL_BYTES\\n');process.exit(1);}},10);";
  const driver="import {execute} from "+JSON.stringify(new URL('./runner.mjs',import.meta.url).href)+";const result=execute(process.execPath,['-e',"+JSON.stringify(target)+"],{log:"+JSON.stringify(log)+",allowFailure:true,raw:true,echoStdout:"+echoStdout+",context:{run:'fixture',source:'fixed',tools:'fixed',selection:'fixed'}});process.stdout.write(JSON.stringify({status:result.status,capture_complete:result.capture_complete}));";
  const child=spawn(process.execPath,['--input-type=module','-e',driver],{stdio:['ignore','pipe','pipe']});
  let diagnostics='',output='';child.stdout.on('data',chunk=>output+=chunk);
  const completion=new Promise((resolve,reject)=>{child.on('error',reject);child.on('close',status=>resolve(status));});
  try {
    await new Promise((resolve,reject)=>{
      const timer=setTimeout(()=>reject(Error('early native diagnostics were not observable')),10000);
      child.stderr.on('data',chunk=>{diagnostics+=chunk;if((!echoStdout||diagnostics.includes('EARLY_FAILURE'))&&diagnostics.includes('EARLY_STDERR')){clearTimeout(timer);resolve();}});
      child.on('error',error=>{clearTimeout(timer);reject(error);});
    });
    assert.equal(child.exitCode,null);assert.equal(diagnostics.includes('EARLY_FAILURE'),echoStdout);
    assert.equal(readFileSync(log+'.stdout','utf8'),'EARLY_FAILURE\n');
    assert.equal(readFileSync(log+'.stderr','utf8'),'EARLY_STDERR\n');
    const running=JSON.parse(readFileSync(log+'.json'));assert.equal(running.state,'running');assert.equal(running.capture_complete,false);
    assert.equal(running.echo_stdout,echoStdout);assert.equal(running.context.selection,'fixed');assert.equal(running.pass,undefined);
  } finally {writeFileSync(gate,'continue');}
  assert.equal(await completion,0);assert.equal(diagnostics.includes('FINAL_BYTES'),echoStdout);assert.deepEqual(JSON.parse(output),{status:1,capture_complete:true});
  assert.equal(readFileSync(log+'.stdout','utf8'),'EARLY_FAILURE\nFINAL_BYTES\n');
  assert.equal(JSON.parse(readFileSync(log+'.json')).status,1);
  assert.equal(hash(readFileSync(log+'.stderr')),hash(Buffer.from('EARLY_STDERR\n')));
});

for(const broken of [false,true])test('diagnostic pipe '+(broken?'failure stays separate':'backpressure preserves bytes')+' and native failure remains known',async()=>{
  const root=realpathSync(mkdtempSync(join(tmpdir(),'keelume-diagnostic-pipe-'))),log=join(root,'native'),size=2*1024*1024;
  const target="process.stdout.write(Buffer.alloc("+size+",120),()=>{process.stderr.write('NATIVE_STDERR_COMPLETE\\n');process.exitCode=7;});";
  const driver="import {execute} from "+JSON.stringify(new URL('./runner.mjs',import.meta.url).href)+";const r=execute(process.execPath,['-e',"+JSON.stringify(target)+"],{log:"+JSON.stringify(log)+",allowFailure:true,raw:true});process.stdout.write(JSON.stringify({...r,stdout:undefined,stderr:undefined}));";
  const child=spawn(process.execPath,['--input-type=module','-e',driver],{stdio:['ignore','pipe','pipe']});
  const output=[],diagnostics=[];child.stdout.on('data',chunk=>output.push(chunk));
  let resume;
  if(broken)child.stderr.destroy();
  else {child.stderr.pause();child.stderr.on('data',chunk=>diagnostics.push(chunk));resume=setTimeout(()=>child.stderr.resume(),250);}
  const timeout=setTimeout(()=>child.kill('SIGKILL'),10000);
  let exit;
  try {exit=await new Promise((resolve,reject)=>{child.on('error',reject);child.on('close',(status,signal)=>resolve({status,signal}));});}
  finally {clearTimeout(timeout);clearTimeout(resume);}
  assert.deepEqual(exit,{status:0,signal:null});
  const result=JSON.parse(Buffer.concat(output));assert.equal(result.status,7);assert.equal(result.signal,null);
  assert.equal(result.capture_complete,true);assert.equal(result.error,undefined);assert(Number.isInteger(result.pid));
  assert.equal(result.diagnostic_complete,!broken);assert.equal(result.capture_shell.status,0);
  assert.equal(hash(readFileSync(log+'.stdout')),hash(Buffer.alloc(size,120)));
  assert.equal(readFileSync(log+'.stderr','utf8'),'NATIVE_STDERR_COMPLETE\n');
  if(broken)assert.match(result.diagnostic_error,/EPIPE|stream.*destroy/i);
  else {assert.equal(result.diagnostic_error,null);assert.equal(hash(Buffer.concat(diagnostics)),hash(Buffer.concat([Buffer.alloc(size,120),Buffer.from('NATIVE_STDERR_COMPLETE\n')])));}
});

test('raw-read failure preserves the known native exit and underlying error',()=>{
  const root=realpathSync(mkdtempSync(join(tmpdir(),'keelume-raw-read-'))),log=join(root,'native');
  const target="process.stdout.write('complete native bytes',()=>{require('node:fs').unlinkSync("+JSON.stringify(log+'.stdout')+");process.exitCode=7;});";
  const result=execute(process.execPath,['-e',target],{log,allowFailure:true,raw:true,echoStdout:false});
  assert.equal(result.status,7);assert.equal(result.signal,null);assert(Number.isInteger(result.pid));
  assert.equal(result.capture_complete,false);assert.match(result.raw_read_error,/ENOENT/);assert.equal(result.error,result.raw_read_error);
  assert.equal(result.capture_shell.status,0);assert.equal(result.diagnostic_complete,true);
});

function controlledCompiler(parent) {
  const bin=join(parent,'controlled-bin'),sysroot=join(parent,'controlled-sysroot'),calls=join(parent,'compiler-calls');
  mkdirSync(bin);mkdirSync(join(sysroot,'bin'),{recursive:true});mkdirSync(join(sysroot,'lib/rustlib',PIN.host,'lib'),{recursive:true});
  writeFileSync(join(sysroot,'lib/librustc_driver.dylib'),'controlled fixture');
  writeFileSync(join(sysroot,'lib/rustlib',PIN.host,'lib/librustc_middle-fixture.rmeta'),'controlled fixture');
  const script='#!'+process.execPath+'\n'+"const fs=require('node:fs');fs.appendFileSync("+JSON.stringify(calls)+",JSON.stringify(process.argv.slice(2))+'\\n');process.stdout.write(process.argv.includes('-vV')?"+JSON.stringify('release: '+PIN.release+'\ncommit-hash: '+PIN.commit+'\nhost: '+PIN.host+'\n')+':'+JSON.stringify(sysroot+'\n')+');';
  for(const path of [join(bin,'rustc'),join(sysroot,'bin/rustc')])writeFileSync(path,script,{mode:0o700});
  return {bin,sysroot,calls,compiler:join(sysroot,'bin/rustc')};
}

test('existing verification-runs and architecture-tool redirects refuse before redirected effects',()=>{
  const {parent,root,base}=copiedRunner(),output=prepareRunnerOutput({},root),outside=join(parent,'redirected');mkdirSync(outside);
  symlinkSync(outside,join(output.runRoot,'verification-runs'));
  const check=execute(process.execPath,[join(root,'tools/architecture/check.mjs'),'check','full','--base',base],
    {cwd:root,env:{CARGO_TARGET_DIR:null,CARGO_BUILD_BUILD_DIR:null},allowFailure:true});
  assert.notEqual(check.status,0);assert.match(check.stderr,/output directory is linked or not a directory/);
  assert.deepEqual(readdirSync(outside),[]);
  unlinkSync(join(output.runRoot,'verification-runs'));
  symlinkSync(outside,join(output.buildRoot,'architecture-tool'));
  const compiler=controlledCompiler(parent),report=join(output.runRoot,'architecture-redirect.json');
  const script='import {setup,withProducerReport} from '+JSON.stringify(join(root,'tools/architecture/runner.mjs'))+';withProducerReport('+JSON.stringify(report)+",{kind:'redirect-control'},r=>setup("+JSON.stringify(output.buildRoot)+',r,'+JSON.stringify(output.runRoot)+'));';
  const result=execute(process.execPath,['--input-type=module','-e',script],{env:{PATH:compiler.bin+':'+process.env.PATH},allowFailure:true});
  assert.notEqual(result.status,0);assert.match(result.stderr,/output directory is linked or not a directory/);
  assert.deepEqual(readdirSync(outside),[]);
});

test('derived compiler target rejects nested repository before compiler qualification',()=>{
  const {parent,root}=copiedRunner(),output=prepareRunnerOutput({},root),compiler=controlledCompiler(parent);
  const target=join(output.buildRoot,'installed-product-'+hash(readFileSync(compiler.compiler)));
  mkdirSync(join(target,'.git'),{recursive:true});
  const report=join(output.runRoot,'nested-target.json');
  const script='import {prepareProductCompiler} from '+JSON.stringify(join(root,'tools/architecture/installed-binary.mjs'))+';prepareProductCompiler('+JSON.stringify(output.buildRoot)+','+JSON.stringify(report)+','+JSON.stringify(output.runRoot)+');';
  const result=execute(process.execPath,['--input-type=module','-e',script],{env:{PATH:compiler.bin+':'+process.env.PATH},allowFailure:true});
  assert.notEqual(result.status,0);assert.match(result.stderr,/output is inside a nested repository/);
  const calls=readFileSync(compiler.calls,'utf8').trim().split('\n').map(line=>JSON.parse(line));
  assert.deepEqual(calls,[[`+${PIN.release}`,'--print','sysroot']]);
  assert.deepEqual(readdirSync(target),['.git']);
});

test('fixture metadata uses the selected build root and overrides both Cargo directories',()=>{
  const {parent,root}=copiedRunner(),output=prepareRunnerOutput({},root),directory=join(output.runRoot,'metadata-control'),bin=join(parent,'cargo-bin'),marker=join(parent,'metadata-environment.json');
  mkdirSync(directory);mkdirSync(bin);
  // Only observes the actual fixture launch environment. A deliberate refusal
  // prevents any claim that this controlled process qualified Cargo metadata.
  writeFileSync(join(bin,'cargo'),'#!'+process.execPath+'\n'+"require('node:fs').writeFileSync("+JSON.stringify(marker)+",JSON.stringify({target:process.env.CARGO_TARGET_DIR,build:process.env.CARGO_BUILD_BUILD_DIR,cwd:process.cwd()}));process.stderr.write('CONTROLLED_METADATA_STOP\\n');process.exitCode=73;",{mode:0o700});
  const script='import {checkMetadataDeclarations} from '+JSON.stringify(join(root,'tools/architecture/fixtures.mjs'))+';import {withProducerReport} from '+JSON.stringify(join(root,'tools/architecture/runner.mjs'))+';withProducerReport('+JSON.stringify(join(directory,'report.json'))+",{kind:'metadata-output-control'},r=>checkMetadataDeclarations("+JSON.stringify(directory)+','+JSON.stringify(output.buildRoot)+',r));';
  const result=execute(process.execPath,['--input-type=module','-e',script],{env:{PATH:bin+':'+process.env.PATH,CARGO_TARGET_DIR:output.buildRoot,CARGO_BUILD_BUILD_DIR:join(parent,'inherited-other')},allowFailure:true});
  assert.notEqual(result.status,0);assert.match(result.stderr,/CONTROLLED_METADATA_STOP/);
  assert.deepEqual(JSON.parse(readFileSync(marker)),{target:join(output.buildRoot,'fixture-metadata'),build:join(output.buildRoot,'fixture-metadata'),cwd:join(directory,'metadata')});
  assert.equal(existsSync(join(directory,'metadata/target')),false);
});

test('private fixture setup reaches the original compiler pin and rustc-dev negative controls',()=>{
  const {parent,root}=copiedRunner(),output=prepareRunnerOutput({},root),directory=join(output.runRoot,'setup-controls');mkdirSync(directory);
  const script='import {checkSetupRejection} from '+JSON.stringify(join(root,'tools/architecture/fixtures.mjs'))+';import {withProducerReport} from '+JSON.stringify(join(root,'tools/architecture/runner.mjs'))+';withProducerReport('+JSON.stringify(join(directory,'report.json'))+",{kind:'setup-output-control'},r=>{for(const mode of ['wrong-version','missing-rustc-dev'])checkSetupRejection(mode,"+JSON.stringify(directory)+','+JSON.stringify(output.buildRoot)+',r);});';
  const result=execute(process.execPath,['--input-type=module','-e',script],{env:{CARGO_TARGET_DIR:output.buildRoot,CARGO_BUILD_BUILD_DIR:join(parent,'inherited-other')},allowFailure:true});
  assert.equal(result.status,0,result.stderr);
  for(const [mode,message] of [['wrong-version','compiler pin mismatch'],['missing-rustc-dev','missing pinned rustc-dev']]) {
    const report=JSON.parse(readFileSync(join(directory,mode,'setup.json')));
    assert.equal(report.pass,false);assert(report.error.includes(message));
    assert.equal(existsSync(join(directory,mode,'target')),false);
    assert.equal(existsSync(join(output.buildRoot,'setup-negative-'+mode)),true);
  }
});


test('producer completion refuses native zero with raw failure while retaining known native rejection',()=>{
  const root=realpathSync(mkdtempSync(join(tmpdir(),'keelume-producer-completion-'))),log=join(root,'native');
  const target="process.stdout.write("+JSON.stringify('{"reason":"build-finished","success":true}\n')+",()=>{require('node:fs').unlinkSync("+JSON.stringify(log+'.stderr')+");process.exitCode=0;});";
  const bad=join(root,'capture-failed.json');
  assert.throws(()=>withProducerReport(bad,{kind:'capture-completion-control'},report=>
    producerCommand(report,process.execPath,['-e',target],{log,allowFailure:true,echoStdout:false})),/complete native result/);
  const rejected=JSON.parse(readFileSync(bad));assert.equal(rejected.pass,false);
  assert.equal(rejected.steps[0].status,0);assert.equal(rejected.steps[0].capture_complete,false);
  assert.match(rejected.steps[0].error,/ENOENT/);assert.match(readFileSync(log+'.stdout','utf8'),/build-finished/);
  const known=join(root,'known-rejection.json');
  withProducerReport(known,{kind:'known-negative-control'},report=>{
    const result=producerCommand(report,process.execPath,['-e',"process.exitCode=7"],{allowFailure:true});
    assert.equal(result.status,7);assert.equal(result.capture_complete,true);
  });
  assert.equal(JSON.parse(readFileSync(known)).pass,true);
  const swallowed=join(root,'swallowed-capture.json');
  assert.throws(()=>withProducerReport(swallowed,{kind:'synthetic-completion-control'},report=>{
    report.steps.push({status:0,signal:null,capture_complete:false,error:'controlled raw capture failure'});
  }),/producer command capture incomplete/);
  assert.equal(JSON.parse(readFileSync(swallowed)).pass,false);
});

test('producer reader refuses a replacement report with a different inventory',async()=>{
  const directory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-producer-snapshot-')));
  const path=join(directory,'producer.json'),replacement=join(directory,'replacement.json');
  const stream=join(directory,'stream'),payload='native output';
  execute('mkfifo',[stream]);
  const before={producer_schema:1,path,status:'completed',originals_complete:true,
    required_originals:[{path:stream,digest:hash(payload),bytes:Buffer.byteLength(payload)}]};
  const after={...before,status:'failed',required_originals:[]};
  save(path,before);save(replacement,after);
  // Opening this writer can finish only after the reader has decoded the
  // original report and opened its required stream. Replace the report then.
  const writer=spawn(process.execPath,['-e',`
    const fs=require('node:fs');
    const [stream,path,replacement,payload]=process.argv.slice(1);
    const fd=fs.openSync(stream,'w');
    fs.renameSync(replacement,path);
    fs.writeFileSync(fd,payload);
    fs.closeSync(fd);
  `,stream,path,replacement,payload],{stdio:'inherit'});
  const finished=once(writer,'exit');
  try {
    assert.throws(()=>producerOriginals(path),/producer report changed during acquisition/);
    assert.deepEqual(await finished,[0,null]);
    assert.deepEqual(JSON.parse(readFileSync(path)),after);
  } finally {
    if(writer.exitCode===null&&writer.signalCode===null)writer.kill();
  }
});

test('native capture supplies EOF for empty input and reports an undelivered nonempty input',()=>{
  const directory=realpathSync(mkdtempSync(join(tmpdir(),'native-empty-input-')));
  const options={cwd:directory,allowFailure:true,echoStdout:false};
  const eof=execute(process.execPath,['-e',
    "const fs=require('node:fs');const bytes=fs.readFileSync(0);process.stdout.write(String(bytes.length));"],
    {...options,log:join(directory,'empty')});
  assert.equal(eof.status,0);assert.equal(eof.capture_complete,true);assert.equal(eof.stdout,'0');
  const text='complete nonempty transport';
  const delivered=execute(process.execPath,['-e',"process.stdout.write(require('node:fs').readFileSync(0))"],
    {...options,log:join(directory,'delivered'),input:Buffer.from(text)});
  assert.equal(delivered.capture_complete,true);assert.equal(delivered.stdout,text);
  const closed=execute(process.execPath,['-e',"require('node:fs').closeSync(0)"],
    {...options,log:join(directory,'undelivered'),input:Buffer.alloc(4*1024*1024,1)});
  assert.equal(closed.status,0);assert.equal(closed.capture_complete,false);assert.match(closed.error,/EPIPE/);
});
