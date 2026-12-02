import test from 'node:test';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {parseNameStatus,planVerification,resolveVerification,mergeExecutions,
  verifyExecutionResults,validateNextestInventory,validateNextestSelection,bindNextestResults,executionIdentity,verificationDigest,verificationBasis,
  assessVerificationRepeat,verificationCostComparison,scopeRevisionSignal,classifyVerificationRetention,
  decodeRustdocList,verifyRustdocResults} from './verification.mjs';
import {readFileSync,mkdtempSync,mkdirSync,writeFileSync,renameSync,unlinkSync,rmSync,closeSync,copyFileSync,realpathSync,existsSync,symlinkSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {ROOT,PIN,execute,sourceIdentity,verificationInputs,verifyDocuments,observeVerificationReports,observeScopeRevision,verificationRawArtifacts,verifyTestBinaries,hash,save,
  withProducerReport,producerCommand,producerOriginals,invokeNextestParser,readReferenceParserReceipt} from './runner.mjs';
import {verificationOptions,benchmarkRequiredOriginals} from './check.mjs';
import {changeNativeSource,readParserInput,retirePublishedParserInputs,acquireRunGeneration} from './retention.mjs';

// These are IPC consumer fixtures, not a second parser. Real nextest
// observations stay raw Buffers; the small derived list below is labelled.
let sharedParser;
const parser=()=>sharedParser??=readReferenceParserReceipt(process.env.KEELUME_REFERENCE_PARSER_RECEIPT,
  process.env.KEELUME_REFERENCE_PARSER_RECEIPT_SHA256);
function parserInventory(raw,rules,required) {
  assert(Buffer.isBuffer(raw));
  return validateNextestInventory(invokeNextestParser(parser(),'inventory',{},[
    {role:'list',bytes:raw}]),rules,required);
}
function parserRunPlan(inputs,selected) {
  return invokeNextestParser(parser(),'run_plan',{cargo_args:inputs,
    selected:selected.filter(row=>row.kind==='test').map(({binary_id,name})=>({binary_id,name}))}).argv;
}
function parserResults(result,selection,inventory) {
  const raw=inventory.list;assert(Buffer.isBuffer(raw)&&Buffer.isBuffer(result.stdout)&&Buffer.isBuffer(result.stderr));
  const decoded=invokeNextestParser(parser(),'inventory',{},[{role:'list',bytes:raw}]);
  const bound={...inventory,tests:decoded.tests};
  const selected=validateNextestSelection(selection,bound);
  const parsed=invokeNextestParser(parser(),'results',{
    selected:selected.map(({binary_id,name})=>({binary_id,name})),argv:result.args,
    termination:{exit_code:result.status,
      signal:result.signal??null,error:result.error??null}},[
    {role:'list',bytes:raw},{role:'stdout',bytes:result.stdout},{role:'stderr',bytes:result.stderr}]);
  return bindNextestResults(parsed,selection,bound);
}
function copyReferenceParser(root) {
  for(const name of ['Cargo.toml','Cargo.lock','src/lib.rs','src/main.rs','tests/contract.rs']) {
    const relative='tools/reference-evidence/rust/'+name,path=join(root,relative);
    mkdirSync(join(path,'..'),{recursive:true});
    copyFileSync(join(ROOT,relative),path);
    assert.equal(hash(readFileSync(path)),hash(readFileSync(join(ROOT,relative))));
  }
}

const target='engine/lib/engine',configuration=target+'/test/debug';
const rules={targets:[{id:target,owners:[{id:'policy-owner'}]}],
  configurations:[{id:configuration,target,test:true,profile:'debug'}]};
const binding={source:'source-a',tools:'pinned-tools',profile:'affected'};
const command=(id,name=({docs:'documents',fmt:'format'}[id]??id))=>({id,kind:'command',command:name,prerequisites:[]});
const selector=(id,prefix)=>({id,kind:'nextest',target,configuration,name_prefix:prefix,prerequisites:['compiler']});
const component=(id,path,quick,affected=[],consumers=[],extra={})=>({id,
  paths:[{kind:'directory',path}],owners:['policy-owner'],quick,affected,consumers,...extra});
const mapping={schema_version:1,witnesses:[command('docs'),command('fmt'),command('architecture'),
  selector('pure','policy::'),selector('transaction','consumer::'),
  {id:'all',kind:'all_debug_tests',prerequisites:['compiler','installed']}],
components:[component('policy','src/policy',['fmt','pure'],[],['consumer']),
  component('consumer','src/consumer',['fmt'],['transaction']),
  component('embedded','skill',['docs'],['transaction']),
  component('docs','docs',['docs']),component('shared','schema',[],[],[],{full:true})],
full:['fmt','all','architecture']};
const tests=[['policy::allow',false],['policy::deny',false],['consumer::commit',false]]
  .map(([name,ignored])=>({target,configuration,name,ignored}));
const plan=(profile,paths,map=mapping)=>planVerification(map,rules,
  {profile,changes:paths.map(path=>({status:'M',paths:[path]}))});
const resolve=p=>resolveVerification(p,tests,{...binding,profile:p.effective_profile});

test('Git NUL transport retains rename/copy ends, deletion and special names',()=>{
  assert.deepEqual(parseNameStatus('R100\0old name.rs\0new\nname.rs\0D\0gone.rs\0C70\0a\0b\0'),[
    {status:'R100',paths:['old name.rs','new\nname.rs']},{status:'D',paths:['gone.rs']},
    {status:'C70',paths:['a','b']}]);
  for(const bad of ['M\0truncated','R100\0old\0','X\0a\0','M\0../outside\0'])
    assert.throws(()=>parseNameStatus(bad),/verification incomplete/);
});

test('quick, affected, embedded and ordinary documentation have distinct coverage',()=>{
  assert.deepEqual(plan('quick',['src/policy/a.rs']).witnesses.map(w=>w.id),['fmt','pure']);
  const affected=resolve(plan('affected',['src/policy/a.rs']));
  assert.equal(affected.executions.length,4);
  assert(affected.witnesses.find(w=>w.id==='transaction').reasons.includes('consumer:policy->consumer'));
  assert.deepEqual(resolve(plan('affected',['docs/notes.md'])).executions.map(w=>w.name),['documents']);
  assert(resolve(plan('affected',['skill/SKILL.md'])).executions.some(w=>w.name==='consumer::commit'));
});

test('rename both sides, additions/deletions and unknown/shared input cannot be omitted',()=>{
  const renamed=planVerification(mapping,rules,{profile:'affected',
    changes:parseNameStatus('R100\0docs/a.md\0skill/a.md\0D\0src/policy/old.rs\0A\0unknown\0')});
  assert.equal(renamed.classifications.length,4);
  assert.equal(renamed.effective_profile,'full');
  assert.equal(plan('quick',['schema/data.json']).effective_profile,'full');
  assert.equal(resolve(renamed).executions.filter(w=>w.kind==='test').length,3);
});

test('multiple matching components union coverage instead of longest-prefix hiding consumers',()=>{
  const map=structuredClone(mapping);
  map.components.push(component('specific','src/policy/detail',['transaction']));
  const p=plan('quick',['src/policy/detail/x.rs'],map);
  assert(p.witnesses.some(w=>w.id==='pure'));
  assert(p.witnesses.some(w=>w.id==='transaction'));
});

test('mapping refuses missing owners, dangling consumers, duplicate ids and stale selectors',()=>{
  for(const mutate of [m=>m.components[0].owners.push('fake'),m=>m.components[0].consumers.push('fake'),
    m=>m.components.push(m.components[0]),m=>m.witnesses.push(m.witnesses[0]),
    m=>m.components[0].quick=['missing']]) {
    const m=structuredClone(mapping);mutate(m);
    assert.throws(()=>plan('quick',['src/policy/a.rs'],m),/verification incomplete/);
  }
  const m=structuredClone(mapping);m.witnesses.find(w=>w.id==='pure').name_prefix='misspelled::';
  assert.throws(()=>resolve(plan('quick',['src/policy/a.rs'],m)),/zero\/stale test selector/);
});

test('no change is not a zero-witness PASS; explicit full still schedules verification',()=>{
  const none=resolve(plan('quick',[]));
  assert.equal(none.status,'no_changes');
  assert.equal(verifyExecutionResults(none,[],{source_before:'source-a',source_after:'source-a'}).pass,false);
  assert(resolve(plan('full',[])).executions.length>0);
});

test('identical tests and prerequisites merge while retaining every reason',()=>{
  const p=plan('full',['src/policy/a.rs']);
  const s=resolve(p);
  assert(s.scheduled_count>s.unique_execution_count);
  const row=s.executions.find(w=>w.name==='policy::deny');
  assert.deepEqual(row.witnesses,['all','pure']);
  assert.deepEqual(s.prerequisites,['compiler','installed']);
});

test('binary, source, profile, configuration and independent sample retain execution identity',()=>{
  const work={kind:'test',configuration,target,name:'policy::deny',witnesses:['one'],reasons:['changed'],prerequisites:[]};
  for(const change of [{configuration:target+'/test/release'},{sample:'independent-2'},
    {binary:'another-binary'},{name:'policy::allow'}])
    assert.equal(mergeExecutions([work,{...work,...change}],binding).length,2);
  for(const change of [{source:'other'},{tools:'other'},{profile:'quick'}])
    assert.notEqual(mergeExecutions([work],binding)[0].identity,
      mergeExecutions([work],{...binding,...change})[0].identity);
  assert.equal(mergeExecutions([work,{...work,witnesses:['two'],reasons:['consumer']}],binding).length,1);
  assert.equal(mergeExecutions([work],binding)[0].identity,
    mergeExecutions([work],{...binding,nonce:'different',label:'renamed'})[0].identity);
});

test('shared parser transport preserves originals and Node retains architecture and binding policy',()=>{
  const directory=mkdtempSync(join(tmpdir(),'keelume-parser-consumer-'));
  const binary='a'.repeat(64),list={'test-count':2,'rust-suites':{engine:{
    'package-name':'engine','binary-name':'engine',kind:'lib',status:'listed',
    'binary-id':'engine','binary-path':'/external/engine',testcases:{
      'policy::allow':{kind:'test',ignored:false,'filter-match':{status:'matches'}},
      'cost::ignored':{kind:'test',ignored:true,'filter-match':{status:'matches'}},
    }}}};
  // Deliberate whitespace makes a lossy parse/reserialize transport observable.
  const raw=Buffer.from(JSON.stringify(list,null,2)+'\n');
  const log=join(directory,'inventory');
  const decoded=invokeNextestParser(parser(),'inventory',{},[{role:'list',bytes:raw}],{log});
  const bytes=readFileSync(log+'.request'),newline=bytes.indexOf(10);
  const header=JSON.parse(bytes.subarray(0,newline));
  assert.equal(header.chunks[0].digest,'sha256:'+hash(raw));
  assert.equal(header.chunks[0].byte_length,raw.length);
  assert.deepEqual(bytes.subarray(newline+1),raw);
  const tests=validateNextestInventory(decoded,rules,[target]);
  assert.throws(()=>validateNextestInventory(decoded,{targets:[]},[]),/unknown nextest target/);
  assert.throws(()=>validateNextestInventory(decoded,rules,['missing/lib/missing']),/missing required target/);
  const inventory={binding,tests,binaries:[{binary_id:'engine',binary_path:'/external/engine',binary}]};
  const row={...tests.find(row=>row.name==='policy::allow'),binary,kind:'test'};
  row.identity=executionIdentity(row,binding);
  const selection={binding,executions:[row]};
  assert.deepEqual(validateNextestSelection(selection,inventory),[row]);
  for(const mutate of [
    value=>value.binding={...binding,source:'other-source'},
    value=>value.binaries[0].binary='b'.repeat(64),
    value=>value.binaries[0].binary_path='/other/binary',
    value=>value.binaries.push({...value.binaries[0]}),
  ]) {const value=structuredClone(inventory);mutate(value);
    assert.throws(()=>validateNextestSelection(selection,value));}
  for(const executions of [[row,row],[{...row,identity:'stale'}],[{...row,binary_path:'/other/binary'}],
    [{...row,configuration:'other'}],[{...row,ignored:true}],[]])
    assert.throws(()=>validateNextestSelection({binding,executions},inventory));
  const parsed={results:[{binary_id:row.binary_id,name:row.name,status:'passed'}]};
  assert.deepEqual(bindNextestResults(parsed,selection,inventory),[{identity:row.identity,status:'passed'}]);
  for(const results of [[],[...parsed.results,...parsed.results],[{...parsed.results[0],binary_id:'other'}],
    [{...parsed.results[0],status:'unknown'}]])
    assert.throws(()=>bindNextestResults({results},selection,inventory));
  assert.throws(()=>invokeNextestParser(parser(),'inventory',{},[
    {role:'list',bytes:Buffer.from('{"test-count":')}]),/shared nextest parser refused inventory/);
});

test('Node maps same-name tests in different binaries to their own execution identities',()=>{
  const tests=['first','second'].map(binary_id=>({target:binary_id+'/lib/'+binary_id,
    configuration:binary_id+'/lib/'+binary_id+'/test/debug',name:'same::name',ignored:false,
    binary_id,binary_path:'/external/'+binary_id,output_name:binary_id+'::'+binary_id+'$same::name'}));
  const binaries=tests.map((row,index)=>({binary_id:row.binary_id,binary_path:row.binary_path,
    binary:String(index+1).repeat(64)}));
  const executions=tests.map((row,index)=>{const work={...row,kind:'test',binary:binaries[index].binary};
    return {...work,identity:executionIdentity(work,binding)};});
  const parsed={results:[{binary_id:'second',name:'same::name',status:'failed'},
    {binary_id:'first',name:'same::name',status:'passed'}]};
  assert.deepEqual(bindNextestResults(parsed,{binding,executions},{binding,tests,binaries}),[
    {identity:executions[0].identity,status:'passed'},{identity:executions[1].identity,status:'failed'}]);
});

test('raw subprocess mode retains non-UTF8 bytes in each original stream',()=>{
  const directory=mkdtempSync(join(tmpdir(),'keelume-raw-bytes-')),log=join(directory,'raw');
  const stdout=Buffer.from([0,255,192,128,10]),stderr=Buffer.from([254,0,10]);
  const result=execute(process.execPath,['-e',
    'process.stdout.write(Buffer.from([0,255,192,128,10]));process.stderr.write(Buffer.from([254,0,10]));'],
  {raw:true,log});
  assert.equal(result.status,0);assert.equal(result.signal,null);assert.equal(result.error,undefined);
  assert.deepEqual(result.stdout,stdout);assert.deepEqual(result.stderr,stderr);
  assert.deepEqual(readFileSync(log+'.stdout'),stdout);assert.deepEqual(readFileSync(log+'.stderr'),stderr);
});

test('shared parser receipt rejects changed source, build command and Cargo artifact',()=>{
  const original=parser(),directory=mkdtempSync(join(tmpdir(),'keelume-parser-receipt-'));
  for(const [index,change] of [
    value=>value.inputs[1].digest='0'.repeat(64),
    value=>value.build.args=value.build.args.filter(arg=>arg!=='--locked'),
    value=>value.artifact.profile.opt_level='0',
  ].entries()) {
    const receipt=structuredClone(original);change(receipt);const path=join(directory,index+'.json');save(path,receipt);
    assert.throws(()=>readReferenceParserReceipt(path,hash(readFileSync(path))));
  }
});

test('known planning and Release changes select current behavior and reject missing required cases',()=>{
  const r=JSON.parse(readFileSync(new URL('../../architecture/rules.json',import.meta.url)));
  const m=JSON.parse(readFileSync(new URL('./verification.json',import.meta.url)));
  const app='keelume-app/lib/keelume_app',cli='keelume-cli/lib/keelume_cli';
  const planning='planning::planning_lifecycle_contract::',evidence='evidence::controlled_run_contract::';
  const namespace=[
    planning+'namespace_misc_survives_public_cold_reads_mutation_after_commit_and_exact',
    planning+'namespace_same_named_plan_orphans_and_known_ids_keep_authority_precedence',
  ];
  const assessment=planning+'ng007_plan_candidate_intent_preserves_originals_and_writer_freshness';
  const exactPlanning=[...namespace,assessment];
  const planningRequired=[
    planning+'ng002_public_init_freeze_prepare_record_correct_revise_and_durable_readiness',
    planning+'ng003_public_approved_orphan_requires_the_exact_original_before_recovery',
    planning+'ng005_public_changed_frozen_promotion_preserves_link_but_later_change_blocks',
    ...exactPlanning,
  ];
  // These current evidence journeys reach the actual context, Current reading,
  // mutation and Release reconciliation consumers; old Release fixtures do not.
  const releaseRequired=[
    evidence+'sealed_release_snapshot_keeps_complete_bytes_and_explicit_refresh',
    evidence+'public_review_resume_resubmit_fresh_evidence_and_historical_accepted',
    'read_view::tests::ng006_held_evidence_preparation_and_current_refresh_preserve_old_readings',
    'read_view::tests::acquired_version_is_immutable_and_freshness_is_explicit',
    'read_view::tests::genesis_read_guards_ignore_derived_cache_without_repair_and_precede_git',
    'read_view::tests::common_read_version_keeps_project_checks_before_git_binding',
  ];
  const excluded=[planning+'public_plan_versions_do_not_infer_source_authority',
    planning+'plan_packet_decoder_keeps_nested_bases_and_literals_opaque'];
  const rows=(target,names)=>names.map(name=>({target,configuration:target+'/test/debug',name,ignored:false}));
  // Small named inventory fixture for selection behavior, not a compiler or
  // execution result. Managed verification still consumes the real inventory.
  const inventory=[...rows(app,[...planningRequired,...releaseRequired,...excluded]),
    ...rows(cli,['args::native_options_contract::native_flags_refuse_before_reading_a_request',
      'output::config_presentation_tests::config_preserves_unknown_fractional_values_without_changing_governance_output']),
    ...rows('keelume-app/test/new_generation_contract',
      ['bootstrap_current_reads_do_not_walk_unrelated_retired_runtime_outputs']),
    ...rows('keelume-cli/test/cli_generation_contract',
      ['herdr_cli_refuses_retired_native_work_routes_for_both_hosts']),
    ...rows('keelume-cli/test/cli_query_contract',
      ['ng002_cli_complete_declared_plan_review_history_and_refusals']),
    ...rows('keelume-cli/test/cli_materials_contract',
      ['typed_materials_cli_preserves_request_and_installation_boundaries'])];
  const p=path=>planVerification(m,r,{profile:'affected',changes:[{status:'M',paths:[path]}]});
  const cases=[
    ['crates/keelume-app/src/planning/tests/planning_lifecycle_contract.rs',
      'app-planning-lifecycle',app+'::planning::planning_lifecycle_contract',planningRequired],
    ['crates/keelume-app/src/read_view/release.rs',
      'app-read-release-current',app+'::read_view::release',releaseRequired],
  ];
  for(const [path,component,owner,required] of cases) {
    const planned=p(path);
    assert.equal(planned.effective_profile,'affected');
    assert.deepEqual(planned.escalations,[]);
    assert.deepEqual(planned.classifications[0].components,[component]);
    assert.deepEqual(planned.classifications[0].owners,[owner]);
    const selected=resolveVerification(planned,inventory,binding);
    for(const name of required)
      assert(selected.executions.some(row=>row.target===app&&row.name===name),name);
    assert(selected.executions.some(row=>row.target==='keelume-cli/test/cli_generation_contract'&&
      row.reasons.includes(`consumer:${component}->public-consumers`)));
    for(const name of excluded)assert(!selected.executions.some(row=>row.name===name),name);
    assert(!selected.executions.some(row=>row.name==='benchmark'));
  }
  const planningPlan=p(cases[0][0]);
  // Each exact Planning journey must remain present and enabled.
  for(const name of exactPlanning) {
    assert.throws(()=>resolveVerification(planningPlan,inventory.filter(row=>row.name!==name),binding),
      /zero\/stale test selector/);
    assert.throws(()=>resolveVerification(planningPlan,inventory.map(row=>
      row.name===name?{...row,ignored:true}:row),binding),/required test is ignored/);
  }
  const full=planVerification(m,r,{profile:'full',changes:[]});
  for(const name of exactPlanning)assert(full.witnesses.some(row=>row.target===app&&row.name_prefix===name));
  for(const path of ['crates/keelume-engine/src/planning/draft/current.rs','crates/keelume-app/src/materials.rs',
    'crates/keelume-app/src/project_preferences.rs']) {
    assert(p(path).witnesses.some(w=>w.target===app&&w.name_prefix===assessment),path);
  }
  for(const path of ['unmapped-current-owner.rs','Cargo.lock'])assert.equal(p(path).effective_profile,'full');
});

test('repository mapping covers current NG consumers and retained controls without claiming deferred owners',()=>{
  const r=JSON.parse(readFileSync(new URL('../../architecture/rules.json',import.meta.url)));
  const m=JSON.parse(readFileSync(new URL('./verification.json',import.meta.url)));
  const p=(profile,path)=>planVerification(m,r,{profile,changes:[{status:'M',paths:[path]}]});
  const selected=(plan,target,prefix)=>plan.witnesses.some(w=>w.kind==='nextest'&&
    w.target===target&&w.configuration===target+'/test/debug'&&w.name_prefix===prefix);
  const disclosureBoundary='materials::tests::native_destinations_cannot_prepare_a_new_disclosure';
  const historicalWork='materials::tests::historical_work_reopens_its_exact_public_report_with_current_authorization';
  const contextTarget='keelume-cli/test/cli_context_handoff_contract';
  const readerPrefix='saved_public_observation_cli_reader_preserves_bytes_and_binding';
  const reachesAppTest=(plan,name)=>plan.witnesses.some(w=>w.kind==='nextest'&&
    w.target==='keelume-app/lib/keelume_app'&&name.startsWith(w.name_prefix));
  const missingSubmit='attempt::attempt_fixed_diff_contract::missing_attempt_submit_has_no_receipt_or_append';
  const emptyContext='read_view::tests::empty_work_package_context_checks_project_before_plan_selection';
  for(const plan of [p('affected','crates/keelume-app/src/lib.rs'),
    planVerification(m,r,{profile:'full',changes:[]})]) {
    for(const name of [missingSubmit,emptyContext])assert(reachesAppTest(plan,name),name);
  }
  const workPackage=p('affected','crates/keelume-app/src/work_package_spec/live.rs');
  assert(reachesAppTest(workPackage,emptyContext));
  assert(selected(workPackage,'keelume-app/test/bootstrap_consumer_contract',undefined));
  const currentPortfolio=plan=>{
    assert(!plan.witnesses.some(w=>w.kind==='all_debug_tests'));
    assert(!plan.witnesses.some(w=>w.kind==='command'&&w.command==='benchmark'));
    assert(!selected(plan,'keelume-app/lib/keelume_app',undefined));
    assert(!selected(plan,'keelume-cli/test/cli_query_contract',undefined));
    assert(!selected(plan,'keelume-v01-harness/test/historical_replay_contract',undefined));
    // Select only the current reader and the pre-dispatch refusal from this mixed target.
    for(const witness of plan.witnesses.filter(w=>w.kind==='nextest'&&w.target===contextTarget))
      assert([readerPrefix,'pre_root_request_order_contract'].includes(witness.name_prefix),contextTarget);
    for(const target of [
      'keelume-cli/test/cli_recovery_install_contract',
      'keelume-v01-harness/test/cli_delivery_contract',
      'keelume-v01-harness/test/cli_planning_review_contract',
      'keelume-v01-harness/test/codex_hook_contract',
      'keelume-v01-harness/test/cumulative_attempt_review_contract',
      'keelume-v01-harness/test/installed_codex_workflow_contract',
      'keelume-v01-harness/test/installed_v01_pilot_contract',
    ])assert(!plan.witnesses.some(w=>w.kind==='nextest'&&w.target===target),target);
    for(const witness of plan.witnesses.filter(w=>w.kind==='nextest'&&
      w.target==='keelume-v01-harness/test/efficiency_gate_contract'))
      assert(['retired_normal_pipeline_refuses_before_running_stages',
        'control_pipeline_failure_reporting_is_independent_of_live_owners'].includes(witness.name_prefix));
  };
  assert.equal(p('quick','docs/contributing/change-record.md').effective_profile,'quick');
  assert.deepEqual(p('affected','docs/contributing/change-record.md').witnesses.map(w=>w.id),['documents']);
  assert.deepEqual(p('affected','docs/examples/example-change.md').witnesses.map(w=>w.id),['documents']);
  const contract=p('quick','CONTRIBUTING.md');
  assert.equal(contract.effective_profile,'full');
  assert(contract.escalations.some(e=>e.component==='project-contract'));
  assert(p('affected','tools/architecture/fixtures/dag.rs').witnesses.some(w=>w.id==='compiler-fixtures'));
  const pathAuthority=p('affected','crates/keelume-app/src/attempt/tests/path_authority_contract.rs');
  assert.equal(pathAuthority.effective_profile,'affected');
  assert.deepEqual(pathAuthority.witnesses.map(w=>w.id),['app-common-path-authority','architecture','format']);
  const evidence=p('affected','crates/keelume-app/src/evidence/run.rs');
  assert.equal(evidence.effective_profile,'affected');
  for(const id of ['app-ng-evidence-run','app-ng-evidence-held','app-ng-evidence-recovery',
    'test:keelume-cli/test/cli_generation_contract','architecture'])
    assert(evidence.witnesses.some(w=>w.id===id),id);
  const engine=p('affected','crates/keelume-engine/src/finding/policy.rs');
  assert(selected(engine,'keelume-engine/lib/keelume_engine','finding::'));
  assert(selected(engine,'keelume-app/lib/keelume_app','work_package_spec::live_candidate_contract::'));
  assert(selected(engine,'keelume-cli/test/cli_generation_contract',undefined));
  currentPortfolio(engine);
  const embedded=p('affected','skills/keelume/SKILL.md');
  assert(embedded.witnesses.some(w=>w.id==='documents'));
  assert(selected(embedded,'keelume-app/test/new_generation_contract',undefined));
  currentPortfolio(embedded);
  for(const path of ['docs/exploration-policy/MINIMAL_V1.md','docs/exploration-policy/OPERATIONS.md']) {
    const method=p('affected',path);
    assert.equal(method.effective_profile,'affected',path);
    assert.deepEqual(method.witnesses.map(w=>w.id),embedded.witnesses.map(w=>w.id),path);
    assert(m.full_documents.includes(path),path);
  }
  assert.equal(p('affected','docs/exploration-policy/other.md').effective_profile,'full');
  for(const path of ['crates/keelume-app/src/host_config.rs',
    'crates/keelume-app/src/host_config/tests.rs']) {
    const config=p('affected',path);
    assert.equal(config.effective_profile,'affected');
    assert(selected(config,'keelume-app/lib/keelume_app','host_config::tests::'));
    assert(selected(config,'keelume-app/lib/keelume_app',
      'installation::tests::historical_method_requires_original_pins_before_inspecting_the_installation'));
    assert(selected(config,'keelume-cli/test/cli_generation_contract',undefined));
  }
  for(const path of ['crates/keelume-app/src/installation.rs',
    'crates/keelume-app/src/installation/tests.rs']) {
    const installation=p('affected',path);
    assert.equal(installation.effective_profile,'affected');
    assert(selected(installation,'keelume-app/lib/keelume_app','installation::tests::historical_method_requires_original_pins_before_inspecting_the_installation'));
    assert(selected(installation,'keelume-cli/test/cli_generation_contract',undefined));
  }
  for(const path of ['args.rs','error.rs','output.rs','commands/mod.rs',
    'commands/config.rs']) {
    const cli=p('affected','crates/keelume-cli/src/'+path);
    assert.equal(cli.effective_profile,'affected');
    assert(selected(cli,'keelume-cli/lib/keelume_cli','args::native_options_contract::'));
    assert(selected(cli,'keelume-cli/lib/keelume_cli','output::config_presentation_tests::'));
    assert(selected(cli,'keelume-cli/test/cli_generation_contract',undefined));
  }
  for(const [path, required] of [
    ['assessment_method.rs',['app-host-config','app-ng-planning-ng007-candidate','app-ng-work-package','app-historical-work-report','architecture']],
    ['materials/text.rs',['app-ng-planning-ng007-candidate','app-ng-work-package','app-materials-selections','app-historical-work-report','architecture']],
  ]) {
    const work=p('affected','crates/keelume-app/src/'+path);
    assert.equal(work.effective_profile,'affected');
    for(const id of required)assert(work.witnesses.some(w=>w.id===id),path+' needs '+id);
  }
  for(const path of ['crates/keelume-app/src/materials.rs','crates/keelume-app/src/materials/tests.rs',
    'crates/keelume-app/src/project_preferences.rs']) {
    const edit=p('affected',path);
    assert.equal(edit.effective_profile,'affected',path);
    for(const name of [disclosureBoundary,historicalWork])assert(selected(edit,'keelume-app/lib/keelume_app',name),path);
  }
  for(const path of ['crates/keelume-cli/src/commands/materials.rs','crates/keelume-cli/src/commands/mod.rs']) {
    const cli=p('affected',path);
    assert.equal(cli.effective_profile,'affected',path);
    assert(selected(cli,'keelume-app/lib/keelume_app',historicalWork),path);
  }
  const assessment=p('affected','crates/keelume-app/src/work_package_spec/assessment.rs');
  const assessmentCases=assessment.witnesses.find(w=>w.id==='app-ng-work-package');
  assert.equal(assessment.effective_profile,'affected');
  assert.deepEqual(assessmentCases.prerequisites,['compiler','installed']);
  const query=p('affected','crates/keelume-cli/tests/cli_query_contract.rs');
  assert(selected(query,'keelume-cli/test/cli_query_contract',
    'ng002_cli_complete_declared_plan_review_history_and_refusals'));
  currentPortfolio(query);
  const archive=p('affected','tests/v01-harness/tests/historical_replay_contract.rs');
  assert(selected(archive,'keelume-v01-harness/test/historical_replay_contract',
    'fixed_archive_integrity_is_independent_of_live_owner_replay'));
  currentPortfolio(archive);

  // Retained historical live tests are compiled, but their changed paths must
  // select current public consumers, never revive the old actor-wire lifecycle.
  const retiredLivePaths=[
    "crates/keelume-cli/tests/cli_recovery_install_contract.rs",
    "tests/v01-harness/tests/cli_delivery_contract.rs",
    "tests/v01-harness/tests/cli_planning_review_contract.rs",
    "tests/v01-harness/tests/codex_hook_contract.rs",
    "tests/v01-harness/tests/cumulative_attempt_review_contract.rs",
    "tests/v01-harness/tests/efficiency_gate_contract.rs",
    "tests/v01-harness/tests/installed_codex_workflow_contract.rs",
    "tests/v01-harness/tests/installed_v01_pilot_contract.rs"
  ];
  for(const path of retiredLivePaths) {
    const affected=p('affected',path);
    currentPortfolio(affected);
    assert(selected(affected,'keelume-cli/test/cli_generation_contract',undefined));
    assert(affected.witnesses.some(w=>w.kind==='command'&&w.command==='architecture'));
  }
  const efficiency=p('affected','tests/v01-harness/tests/efficiency_gate_contract.rs');
  for(const name of ['retired_normal_pipeline_refuses_before_running_stages',
    'control_pipeline_failure_reporting_is_independent_of_live_owners'])
    assert(selected(efficiency,'keelume-v01-harness/test/efficiency_gate_contract',name));

  // Changed-component and consumer coverage is unioned with full. These real
  // source categories formerly reintroduced whole retired live targets even
  // when the full list itself was narrowed. Actual cumulative Git inputs and
  // nonzero test inventory remain separate required execution evidence.
  const cumulative=planVerification(m,r,{profile:'affected',changes:[
    ...retiredLivePaths,
    'crates/keelume-engine/src/work_package_spec/live.rs',
    'crates/keelume-app/src/work_package_spec/live.rs',
    'crates/keelume-app/src/test_support/planning.rs',
    'crates/keelume-cli/tests/cli_query_contract.rs',
    'crates/keelume-cli/tests/cli_context_handoff_contract.rs',
    'tests/v01-harness/tests/historical_replay_contract.rs',
    'skills/keelume/SKILL.md',
    'architecture/rules.json',
  ].map(path=>({status:'M',paths:[path]}))});
  assert.equal(cumulative.effective_profile,'full');
  const unknown=p('quick','unmapped-new-file'),shared=p('quick','Cargo.lock');
  for(const full of [cumulative,unknown,shared,p('full','crates/keelume-app/src/work_package_spec/live.rs'),
    planVerification(m,r,{profile:'full',changes:[]})]) {
    assert.equal(full.effective_profile,'full');
    currentPortfolio(full);
    assert(selected(full,contextTarget,readerPrefix));
    assert(selected(full,contextTarget,'pre_root_request_order_contract'));
    for(const command of ['documents','format','node','architecture','clippy',
      'compiler-fixtures','pure-api','rustdoc','release-store'])
      assert(full.witnesses.some(w=>w.kind==='command'&&w.command===command),command);
    for(const target of ['keelume-engine/lib/keelume_engine','keelume-model/lib/keelume_model',
      'keelume-store/lib/keelume_store','keelume-git/lib/keelume_git',
      'keelume-app/test/bootstrap_consumer_contract','keelume-app/test/new_generation_contract',
      'keelume-cli/test/cli_generation_contract'])
      assert(selected(full,target,undefined),target);
    for(const prefix of ['project_bootstrap::',
      'planning::planning_lifecycle_contract::ng002_',
      'planning::planning_lifecycle_contract::ng003_public_',
      'planning::planning_lifecycle_contract::ng005_',
      'planning::planning_lifecycle_contract::namespace_misc_survives_public_cold_reads_mutation_after_commit_and_exact',
      'planning::planning_lifecycle_contract::namespace_same_named_plan_orphans_and_known_ids_keep_authority_precedence',
      'planning::planning_lifecycle_contract::ng007_plan_candidate_intent_preserves_originals_and_writer_freshness',
      'work_package_spec::live_candidate_contract::','compile::phase_work_contract::',
      'compile::store_compilation_contract::',
      'installation::tests::historical_method_requires_original_pins_before_inspecting_the_installation',
      'host_config::tests::',
      
      disclosureBoundary,historicalWork,
      'materials::tests::material_read_selections_are_constraints_not_root_overrides',
      'workspace_edit::tests::workspace_public_four_operations_and_fresh_reservation_recovery',
      'read_view::tests::genesis_final_guards_reject_suffix_and_head_races_without_mutating_views'])
      assert(selected(full,'keelume-app/lib/keelume_app',prefix),prefix);
    assert(selected(full,'keelume-cli/test/cli_query_contract',
      'ng002_cli_complete_declared_plan_review_history_and_refusals'));
    assert(selected(full,'keelume-v01-harness/test/historical_replay_contract',
      'fixed_archive_integrity_is_independent_of_live_owner_replay'));
    assert(selected(full,'keelume-cli/lib/keelume_cli','args::native_options_contract::'));
    assert(selected(full,'keelume-cli/lib/keelume_cli','output::config_presentation_tests::'));
    // These journeys consume the runner's qualified CLI, including the WP
    // assessment reader that receives a create-only report from its writer.
    assert.deepEqual(full.witnesses.filter(w=>w.prerequisites.includes('installed')).map(w=>w.id),
      ['app-ng-work-package']);
  }
  const reference=planVerification(m,r,{profile:'affected',changes:[{status:'M',
    paths:['tools/reference-evidence/rust/src/lib.rs']}]});
  assert.equal(reference.effective_profile,'full');
  assert(reference.witnesses.some(row=>row.kind==='command'&&row.command==='reference-rust-contracts'));
  // This is the currently delivered NG portfolio, not completion of all nine
  // owner Tasks. Later owner integration must update its consumer selectors;
  // a new App/CLI test prefix is not implicitly selected or claimed tested.
  assert(m.witnesses.some(w=>w.kind==='command'&&w.command==='benchmark'&&
    w.prerequisites.includes('installed')));
});

test('required ignored tests and duplicate inventory are not successful selection',()=>{
  const p=plan('quick',['src/policy/a.rs']);
  assert.throws(()=>resolveVerification(p,[{...tests[0],ignored:true}],binding),/required test is ignored/);
  assert.throws(()=>resolveVerification(p,[...tests,tests[0]],binding),/duplicate test inventory/);
});

test('audited document consumers retain every witness when exact governance provenance is mixed in',()=>{
  const m=JSON.parse(readFileSync(join(ROOT,'tools/architecture/verification.json')));
  const r=JSON.parse(readFileSync(join(ROOT,'architecture/rules.json')));
  const governance=[
    {status:'M',paths:['.cpb/events.jsonl']},
    {status:'A',paths:['.cpb/plans/CORE-REFACTOR/revisions/83.md']},
    {status:'A',paths:['.cpb/tasks/ExampleTask/revisions/7.md']},
  ];
  for(const profile of ['quick','affected']) {
    for(const paths of [
      ['docs/contributing/change-record.md'],
      ['skills/keelume/references/governance-workflow.md'],
      ['docs/contributing/change-record.md','skills/keelume/SKILL.md'],
    ]) {
      const changes=paths.map(path=>({status:'M',paths:[path]}));
      const ordinary=planVerification(m,r,{profile,changes});
      const mixed=planVerification(m,r,{profile,changes:[...changes,...governance]});
      assert.equal(mixed.effective_profile,profile);
      assert.deepEqual(mixed.witnesses,ordinary.witnesses);
      assert.deepEqual(mixed.impact_components,ordinary.impact_components);
      for(const change of governance) {
        const row=mixed.classifications.find(row=>row.path===change.paths[0]);
        assert.equal(row.impact,'provenance');
        assert.deepEqual(row.statuses,[change.status]);
      }
      if(profile==='affected'&&paths.some(path=>path.startsWith('skills/'))) {
        assert(mixed.witnesses.some(row=>row.id==='documents'));
        assert(mixed.witnesses.some(row=>row.id==='test:keelume-app/test/new_generation_contract'));
      }
    }
    const only=planVerification(m,r,{profile,changes:governance});
    assert.equal(only.status,'provenance_only');
    assert.deepEqual(only.witnesses,[]);
    assert.deepEqual(only.escalations,[]);
    // The coordinator must branch before resolving execution. Do not relax
    // either the nonzero execution guard or the completion guard.
    assert.throws(()=>resolveVerification(only,[],binding),/zero required executions/);
    const result=verifyExecutionResults({...only,binding,executions:[]},[],
      {source_before:binding.source,source_after:binding.source});
    assert.equal(result.pass,false);
    assert(result.failures.includes('no_verification_execution'));
  }
  const explicit=planVerification(m,r,{profile:'full',changes:governance});
  assert.equal(explicit.status,'selected');
  assert.equal(explicit.effective_profile,'full');
  assert.deepEqual(explicit.witnesses.map(row=>row.id),
    [...new Set(m.full)].sort((a,b)=>a.localeCompare(b)));
});

test('unproved governance shapes, statuses, overlaps and mixed consumers retain full',()=>{
  const m=JSON.parse(readFileSync(join(ROOT,'tools/architecture/verification.json')));
  const r=JSON.parse(readFileSync(join(ROOT,'architecture/rules.json')));
  const events='.cpb/events.jsonl',revision='.cpb/tasks/T/revisions/2.md';
  const document={status:'M',paths:['docs/contributing/change-record.md']};
  const select=(changes,map=m)=>planVerification(map,r,{profile:'affected',changes});
  const cases=[
    ...['A','D','T','U','X',undefined].map(status=>({status,paths:[events]})),
    ...['M','D','T','U','X',undefined].map(status=>({status,paths:[revision]})),
    ...['R100','C100'].map(status=>({status,paths:[revision,'docs/contributing/moved.md']})),
    ...[
      '.cpb/project.json','.cpb/events.jsonl.backup',
      '.cpb/tasks/T/revisions/0.md','.cpb/tasks/T/revisions/01.md',
      '.cpb/tasks/T/revisions/-1.md','.cpb/tasks/T/revisions/2.MD',
      '.cpb/tasks/T/extra/revisions/2.md','.cpb/plans/P/revisions/2.md.backup',
    ].map(path=>({status:'A',paths:[path]})),
  ];
  for(const change of cases) {
    const selected=select([document,change]);
    assert.equal(selected.effective_profile,'full',JSON.stringify(change));
    for(const path of change.paths) {
      const row=selected.classifications.find(row=>row.path===path);
      assert(row,path);
      assert.deepEqual(row.statuses,[change.status??null]);
    }
  }
  for(const statuses of [['A','M'],['M','A'],['A',undefined]]) {
    const selected=select([document,...statuses.map(status=>({status,paths:[revision]}))]);
    assert.equal(selected.effective_profile,'full');
    assert.deepEqual(selected.classifications.find(row=>row.path===revision).statuses,
      [...new Set(statuses.map(status=>status??null))].sort());
  }
  const known={status:'M',paths:[events]};
  for(const path of [
    'crates/keelume-engine/src/work_package_spec/live.rs','unmapped-input',
    'Cargo.lock','tools/architecture/verification.mjs',
    'fixtures/new-fixture.json','CONTRIBUTING.md',
  ])assert.equal(select([document,known,{status:'M',paths:[path]}]).effective_profile,'full',path);

  const overlap=structuredClone(m);
  overlap.components.find(row=>row.id==='ordinary-docs').paths.push({kind:'file',path:events});
  const overlapping=select([document,known],overlap);
  assert.equal(overlapping.effective_profile,'full');
  assert.equal(overlapping.classifications.find(row=>row.path===events).impact,'unknown');
  assert(overlapping.classifications.find(row=>row.path===events).components.includes('ordinary-docs'));

  const downstream=structuredClone(m);
  downstream.components.find(row=>row.id==='ordinary-docs').consumers.push('app-work-package-spec');
  assert.equal(select([document,known],downstream).effective_profile,'full');
  const undeclared=structuredClone(m);delete undeclared.governance_provenance_consumers;
  assert.equal(select([document,known],undeclared).effective_profile,'full');
});

test('provenance and full document declarations reject dangling, duplicate and unsafe inputs',()=>{
  const original=JSON.parse(readFileSync(join(ROOT,'tools/architecture/verification.json')));
  const r=JSON.parse(readFileSync(join(ROOT,'architecture/rules.json')));
  for(const mutate of [
    m=>m.governance_provenance_consumers=['not-a-component'],
    m=>m.governance_provenance_consumers=['ordinary-docs','ordinary-docs'],
    m=>m.governance_provenance_consumers=[],
    m=>m.full_documents=['../outside.md'],
    m=>m.full_documents=['README.md','README.md'],
    m=>m.full_documents=['Cargo.toml'],
    m=>m.full_documents=[],
  ]) {
    const m=structuredClone(original);mutate(m);
    assert.throws(()=>planVerification(m,r,{profile:'full',changes:[]}),/verification incomplete/);
  }
});

test('actual affected mapping retains authority doctests and the external App output consumer',()=>{
  const m=JSON.parse(readFileSync(join(ROOT,'tools/architecture/verification.json')));
  const r=JSON.parse(readFileSync(join(ROOT,'architecture/rules.json')));
  const select=path=>planVerification(m,r,{profile:'affected',changes:[{status:'M',paths:[path]}]}).witnesses;
  for(const path of ['review/model.rs','attempt/mod.rs','work_package_spec/context.rs',
    'lease/mod.rs','evidence/model.rs','plan_transition/policy.rs'])
    assert(select('crates/keelume-engine/src/'+path).some(w=>w.id==='rustdoc'),path);
  assert(select('crates/keelume-app/src/lib.rs').some(w=>w.id==='test:keelume-app/test/bootstrap_consumer_contract'));
});

test('real Cargo completion rejects ignored rustdoc and retains successful nextest output',()=>{
  const root=mkdtempSync(join(tmpdir(),'keelume-rustdoc-completion-')),project=join(root,'project');
  mkdirSync(project);
  writeFileSync(join(project,'Cargo.toml'),'[package]\nname="rustdoc-witness"\nversion="0.0.0"\nedition="2024"\n[lib]\npath="lib.rs"\n');
  writeFileSync(join(project,'Cargo.lock'),'version=4\n[[package]]\nname="rustdoc-witness"\nversion="0.0.0"\n');
  const source=join(project,'lib.rs'),fence=String.fromCharCode(96).repeat(3);
  const doc=ignored=>'/// '+fence+'compile_fail'+(ignored?',ignore':'')+'\n/// let wrong: u8 = "not a number";\n/// '+fence+'\npub struct Contract;\n';
  const run=(...args)=>execute('cargo',['+1.97.1','test','--doc','--offline','--locked','--',...args],
    {cwd:project,env:{CARGO_TARGET_DIR:join(root,'target'),CARGO_BUILD_BUILD_DIR:join(root,'target')},allowFailure:true});
  writeFileSync(source,doc(false));
  const listed=run('--list','--format','pretty'),expected=decodeRustdocList(listed);
  const passed=run('--format','pretty');
  assert.equal(verifyRustdocResults(passed,expected).passed,1);
  assert.throws(()=>verifyRustdocResults({...passed,stdout:''},expected),/incomplete/);
  assert.throws(()=>verifyRustdocResults(passed,[...expected,'unexecuted']),/incomplete/);
  assert.throws(()=>decodeRustdocList({...listed,stdout:'0 tests, 0 benchmarks\n'}),/zero/);
  writeFileSync(source,doc(true));
  const ignoredList=decodeRustdocList(run('--list','--format','pretty')),ignored=run('--format','pretty');
  assert.equal(ignored.status,0);
  assert.throws(()=>verifyRustdocResults(ignored,ignoredList),/ignored/);
  // One tiny fixture qualifies the real runner flags without repeating a
  // costly scale witness merely to recover previously missing output.
  writeFileSync(source,doc(false)+[
    '#[test] fn captured_output() { println!("RF008_STDOUT_PHASE"); eprintln!("RF008_STDERR_PHASE"); }',
    '#[test] fn excluded_normal() { panic!("unselected normal test executed"); }',
    '#[test] #[ignore] fn excluded_ignored() { panic!("unselected ignored test executed"); }',
  ].join('\n')+'\n');
  const nextest=process.env.KEELUME_NEXTEST;
  assert(nextest?.startsWith('/'),'KEELUME_NEXTEST must name pinned nextest 0.9.140');
  const env={CARGO_TARGET_DIR:join(root,'target'),CARGO_BUILD_BUILD_DIR:join(root,'target'),
    RUSTUP_TOOLCHAIN:'1.97.1',NEXTEST_EXPERIMENTAL_LIBTEST_JSON:'1'};
  assert.match(execute(nextest,['nextest','--version'],{env}).stdout,/^cargo-nextest 0\.9\.140(?:\s|$)/);
  const list=execute(nextest,['nextest','list','--offline','--locked','--user-config-file','none',
    '--profile','default','--ignore-default-filter','--run-ignored','all','--message-format','json'],
    {cwd:project,env,log:join(root,'nextest-list'),raw:true});
  const listValue=list.stdout,fixtureTarget='rustdoc-witness/lib/rustdoc_witness';
  const actualTests=parserInventory(listValue,{targets:[{id:fixtureTarget}]},[fixtureTarget]);
  for(const row of actualTests)row.binary=hash(readFileSync(row.binary_path));
  const fixtureSource=()=>verificationDigest(['Cargo.toml','Cargo.lock','lib.rs']
    .map(name=>[name,hash(readFileSync(join(project,name)))]));
  const fixtureBinding={source:fixtureSource(),tools:hash(readFileSync(nextest)),profile:'qualification'};
  const selection=resolveVerification({status:'selected',witnesses:[{
    id:'captured',kind:'nextest',target:fixtureTarget,configuration:fixtureTarget+'/test/debug',
    name_prefix:'captured_output',reasons:['qualified_exact_execution'],prerequisites:[]}]},
    actualTests,fixtureBinding);
  const inventory={binding:fixtureBinding,list:listValue,
    binaries:[...new Map(actualTests.map(row=>[row.binary_id,{
      binary_id:row.binary_id,binary_path:row.binary_path,binary:row.binary}])).values()]};
  verifyTestBinaries(actualTests);
  const output=execute(nextest,parserRunPlan(['--offline','--locked'],selection.executions),
    {cwd:project,env,log:join(root,'nextest'),allowFailure:true,raw:true});
  assert.equal(output.status,0,output.stderr.toString());
  for(const marker of ['RF008_STDOUT_PHASE','RF008_STDERR_PHASE'])
    assert(readFileSync(join(root,'nextest.stdout'),'utf8').includes(marker)||
      readFileSync(join(root,'nextest.stderr'),'utf8').includes(marker),'missing retained '+marker);
  verifyTestBinaries(actualTests);
  assert.equal(fixtureSource(),fixtureBinding.source);
  assert.equal(hash(readFileSync(nextest)),fixtureBinding.tools);
  assert.equal(parserResults(output,selection,inventory)[0].status,'passed');
  const suites=new TextDecoder('utf-8',{fatal:true}).decode(output.stdout).split('\n').filter(Boolean).map(line=>JSON.parse(line))
    .filter(row=>row.type==='suite');
  assert.equal(suites[0].test_count,2);
  assert.equal(suites[1].ignored,1);
  assert.equal(suites[1].filtered_out,1);
});

test('every selected execution must finish; exit-zero cannot cover missing/skipped/failed work',()=>{
  const s=resolve(plan('affected',['src/policy/a.rs']));
  const results=s.executions.map(({identity})=>({identity,status:'passed'}));
  const facts={source_before:'source-a',source_after:'source-a'};
  assert.equal(verifyExecutionResults(s,results,facts).pass,true);
  for(const status of ['failed','skipped','cancelled','timed_out',undefined])
    assert.equal(verifyExecutionResults(s,[{...results[0],status},...results.slice(1)],facts).pass,false);
  assert.equal(verifyExecutionResults(s,results.slice(1),facts).pass,false);
  assert.equal(verifyExecutionResults(s,[...results,results[0]],facts).pass,false);
  assert.equal(verifyExecutionResults(s,[...results,{identity:'invented',status:'passed'}],facts).pass,false);
  assert.equal(verifyExecutionResults(s,results,{...facts,source_after:'drift'}).pass,false);
  assert.equal(verifyExecutionResults(s,results,{...facts,process_failed:true}).pass,false);
});

test('scope is a supplied fact; coverage never claims implementation, evidence or new authority',()=>{
  const p=planVerification(mapping,rules,{profile:'affected',allowed_paths:['docs/a.md'],
    changes:[{status:'M',paths:['src/policy/a.rs']}]});
  assert.equal(p.classifications[0].scope,'outside_scope');
  assert.equal(p.classifications[0].implementation,'not_assessed');
  assert.equal(p.classifications[0].evidence,'not_assessed');
  assert.equal(p.witnesses.some(w=>w.id==='transaction'),true);
});

const repeatBasis=verificationBasis('a'.repeat(64),'full','b'.repeat(64));
const previous=(digest='c'.repeat(64),time=10)=>({path:'/retained/'+digest,verified:true,digest,
  report:{basis:repeatBasis,execution_started:true,started_at_ms:time,status:'completed',costs:{total_ms:120},
    selection:{executions:[{identity:'same-test'}]}}});
const disposition=(trigger=previous())=>({schema_version:1,trigger_digest:trigger.digest,
  basis_digest:repeatBasis.digest,purpose:'sample',question:'Does a second warm sample reproduce this cost?',
  next_step:'Execute the same selection and retain both observations without treating this as evidence reuse.'});

test('comparable full work requires a specific source-bound purpose, not a label or nonce',()=>{
  const prior=previous();
  assert.equal(assessVerificationRepeat(repeatBasis,[prior]).allowed,false);
  const allowed=assessVerificationRepeat(repeatBasis,[prior],disposition());
  assert.equal(allowed.allowed,true);
  assert.equal(allowed.comparison,'same_requested_work');
  assert.equal(assessVerificationRepeat({...repeatBasis,label:'new',nonce:'new'},[prior]).allowed,false);
  for(const change of [{basis_digest:'d'.repeat(64)},{trigger_digest:'d'.repeat(64)},
    {purpose:'reassessed'},{question:''},{next_step:''}])
    assert.throws(()=>assessVerificationRepeat(repeatBasis,[prior],{...disposition(),...change}));
  // A subsequent executed report consumes the previous trigger. Reusing its
  // old disposition or renaming the old report cannot create a lasting waiver.
  const later=previous('e'.repeat(64),11);
  assert.throws(()=>assessVerificationRepeat(repeatBasis,[prior,later],disposition()),/stale disposition/);
  assert.equal(assessVerificationRepeat(repeatBasis,[prior,later],disposition(later)).allowed,true);
  assert.equal(assessVerificationRepeat(repeatBasis,[{...prior,path:'/renamed/report'}]).allowed,false);
});

test('only a confirmed, published full success at this candidate offers the repeat for investigation',()=>{
  const commit='c'.repeat(40);
  const outcome=(status,number)=>{
    const row=previous(String(number).repeat(64),number);
    row.publication_bound=true;row.result_status=status;row.result_confirmed=true;
    row.report.source={commit};row.report.status=status;
    row.report.result_record={pass:status==='completed',digest:verificationDigest([number,status])};
    return row;
  };
  const pass=outcome('completed',1),failure=outcome('failed',2);
  const inspect=(rows,answer=null)=>assessVerificationRepeat(repeatBasis,rows,answer,commit);
  const original=inspect([pass]);
  assert.equal(original.result_history.status,'available');
  assert.equal(original.rework_signal.original_result.path,pass.path);
  assert.equal(inspect([pass],disposition(pass)).rework_signal.signal_id,original.rework_signal.signal_id);
  assert.equal(inspect([failure]).result_history.status,'failed');
  assert.equal(inspect([pass,failure]).result_history.status,'conflicting');
  assert.equal(inspect([pass,{...failure,verified:false,result_confirmed:false}]).result_history.status,'unknown');
  for(const row of [inspect([failure]),inspect([pass,failure]),inspect([{...pass,publication_bound:false}]),
    inspect([pass,{...failure,verified:false}]),assessVerificationRepeat(repeatBasis,[pass],null,'d'.repeat(40))])
    assert.equal(row.rework_signal,undefined);
});

test('missing/incomparable costs stay unknown, refused executions never become a baseline',()=>{
  assert.equal(assessVerificationRepeat(repeatBasis,[]).comparison,'unknown');
  assert.equal(assessVerificationRepeat(repeatBasis,[{...previous(),verified:false}]).allowed,true);
  const refused=previous();refused.report.execution_started=false;refused.report.status='refused';
  assert.equal(assessVerificationRepeat(repeatBasis,[refused]).comparison,'unknown');
  const changed=verificationBasis('d'.repeat(64),'full','b'.repeat(64));
  assert.equal(assessVerificationRepeat(changed,[previous()]).comparison,'unknown');
  assert.throws(()=>assessVerificationRepeat(changed,[previous()],disposition()));
  const current={status:'completed',costs:{total_ms:100},selection:{executions:[{identity:'same-test'}]}};
  assert.equal(verificationCostComparison(repeatBasis,current,previous()).delta_ms,-20);
  for(const p of [undefined,{...previous(),verified:false}])
    assert.equal(verificationCostComparison(repeatBasis,current,p).status,'unknown');
  assert.equal(verificationCostComparison(changed,current,previous()).delta_ms,null);
  assert.equal(verificationCostComparison(repeatBasis,{status:'failed'},previous()).delta_ms,null);
  assert.equal(verificationCostComparison(repeatBasis,{...current,selection:{executions:[{identity:'other'}]}},previous()).status,'unknown');
});

test('fixed-governor scope reader binds complete original revision bytes and identities', t => {
  const root = realpathSync(mkdtempSync(join(tmpdir(), 'keelume-scope-originals-')));
  t.after(() => rmSync(root, {recursive:true, force:true}));
  const task = 'SCOPE-FIXTURE';
  const digest = bytes => createHash('sha256').update(bytes).digest('hex');
  const scope = {allowed_paths:['src/example.rs'], goal:'Exercise the legacy scope reader', task_id:task};
  const semantic = JSON.stringify({algorithm:'cpb-declaration-semantic-v1', kind:'task_spec_revision', value:scope});
  const originals = ['frozen', 'approved'].map((state, index) => {
    const revision = index + 2;
    const model = {...scope, revision, schema_version:1, state};
    const encoded = JSON.stringify(model);
    // Keep the original envelope order and escaping. The reader hashes the entire file.
    const bytes = Buffer.from([
      '+++',
      'schema_version = 1',
      'kind = "task_spec_revision"',
      'id = ' + JSON.stringify(task),
      'revision = ' + revision,
      'content_digest = "sha256:' + digest(encoded) + '"',
      'semantic_digest = "sha256:' + digest(semantic) + '"',
      'model_json = ' + JSON.stringify(encoded),
      'semantic_json = ' + JSON.stringify(semantic),
      '+++',
      '',
      'Synthetic revision — ' + state + '.',
      '',
    ].join('\n'));
    return {revision, model, bytes};
  });
  const directory = join(root, '.cpb/tasks', task, 'revisions');
  mkdirSync(directory, {recursive:true});
  const observed = originals.map(original => {
    const path = join(directory, original.revision + '.md');
    writeFileSync(path, original.bytes);
    const row = observeScopeRevision(path);
    assert.equal(row.path, realpathSync(path));
    assert.equal(row.digest, digest(original.bytes));
    assert.equal(row.model.task_id, task);
    assert.deepEqual(row.model, original.model);
    assert.equal(row.model.revision, original.revision);
    assert.deepEqual(readFileSync(path), original.bytes);
    return row;
  });
  assert.equal(observed[0].model.state, 'frozen');
  assert.equal(observed[1].model.state, 'approved');
  const signal = scopeRevisionSignal(observed[0], observed[1]);
  assert.equal(signal.status, 'structured_scope_delta');
  assert.equal(signal.authority, false);
  assert.deepEqual(signal.sources, observed.map(({path,digest}) => ({path,digest})));
  assert.deepEqual(signal.revisions, [2, 3]);
  assert.deepEqual(signal.added, []);
  assert.deepEqual(signal.removed, []);
  assert.deepEqual(signal.changed_fields, []);

  const productDirectory = join(root, '.keelume/work_packages', task, 'revisions');
  mkdirSync(productDirectory, {recursive:true});
  const productPath = join(productDirectory, '3.md');
  writeFileSync(productPath, originals[1].bytes);
  assert.throws(() => observeScopeRevision(productPath), /original formal Task revision path/);

  const foreignDirectory = join(root, '.cpb/tasks/OTHER/revisions');
  mkdirSync(foreignDirectory, {recursive:true});
  const foreignPath = join(foreignDirectory, '3.md');
  writeFileSync(foreignPath, originals[1].bytes);
  assert.throws(() => observeScopeRevision(foreignPath), /path\/identity mismatch/);
  const wrongRevision = join(directory, '4.md');
  writeFileSync(wrongRevision, originals[1].bytes);
  assert.throws(() => observeScopeRevision(wrongRevision), /path\/identity mismatch/);
});

test('scope revisions only signal explicit structured changes, not authority or wasted time',()=>{
  const a={path:'/canonical/.cpb/tasks/T/revisions/2.md',digest:'a'.repeat(64),
    model:{schema_version:1,task_id:'T',revision:2,state:'approved',goal:'same',allowed_paths:['a']}};
  const b={path:'/canonical/.cpb/tasks/T/revisions/5.md',digest:'b'.repeat(64),
    model:{...a.model,revision:5,allowed_paths:['a','b']}};
  assert.deepEqual(scopeRevisionSignal(a,b).added,['b']);
  assert.equal(scopeRevisionSignal(a,b).authority,false);
  assert.equal(scopeRevisionSignal(a,{...b,model:{...b.model,goal:'changed'}}).status,'unknown');
  assert.equal(scopeRevisionSignal(null,b).status,'unknown');
  assert.equal(scopeRevisionSignal(b,a).status,'unknown');
});

test('retirement cannot erase live raw claims, missing originals or unknown users/dependencies',()=>{
  const raw={path:'/retained/raw.stdout',digest:'a'.repeat(64),exists:true,live_claims:['V1','V2'],
    dependencies_complete:true,in_use:false,rebuildable:true,rebuild:'rerun fixed source'};
  const classify=change=>classifyVerificationRetention([{...raw,...change}])[0];
  assert.equal(classify({}).status,'retain');
  assert.equal(classify({exists:false}).status,'unavailable');
  assert.equal(classify({live_claims:null}).status,'unknown');
  assert.equal(classify({live_claims:[],dependencies_complete:false}).status,'unknown');
  assert.equal(classify({live_claims:[],in_use:null}).status,'unknown');
  assert.equal(classify({live_claims:[],irreplaceable:true}).status,'retain');
  assert.equal(classify({live_claims:[]}).status,'retirement_candidate');
  assert.equal(classify({live_claims:[]}).delete_authorized,false);
  assert.equal(classify({live_claims:[],rebuildable:false}).status,'retain');
});

test('legacy result remains unknown while raw availability is observed independently',()=>{
  const runs=mkdtempSync(join(tmpdir(),'keelume-verification-reports-')),directory=join(runs,'run-original');
  mkdirSync(directory);writeFileSync(join(directory,'test.stdout'),'original test output\n');
  const source={files:[['one.rs','x']],commit:'f'.repeat(40)};
  source.digest=hash(JSON.stringify(source.files));
  const tool_inputs={node:'fixture-tools'},basis=verificationBasis(source.digest,'full',verificationDigest(tool_inputs));
  const report={schema_version:2,kind:'verification-run',source,basis,tool_inputs,
    execution_started:true,started_at_ms:10,status:'failed',pass:false,
    raw_artifacts:verificationRawArtifacts(directory)};
  const path=join(directory,'verification.json');save(path,report);
  const observations=observeVerificationReports(runs);
  assert.equal(observations[0].verified,false);
  assert.equal(observations[0].result_status,'unknown');
  assert.equal(observations[0].raw_availability.status,'available');
  assert.equal(assessVerificationRepeat(basis,observations).allowed,true);
  writeFileSync(join(directory,'test.stdout'),'changed original\n');
  assert.equal(observeVerificationReports(runs)[0].verified,false);
  assert.equal(observeVerificationReports(runs)[0].raw_availability.status,'drifted');
  assert.equal(assessVerificationRepeat(basis,observeVerificationReports(runs)).comparison,'unknown');
  save(path,{...report,tool_inputs:{node:'other'}});
  assert.equal(observeVerificationReports(runs)[0].verified,false);
});

test('public options preserve read-only inspection and reject incomplete/duplicate disposition inputs',()=>{
  assert.equal(verificationOptions(['full','--inspect','--previous-report','/report']).inspect,true);
  assert.equal(verificationOptions(['full','--disposition','/response']).disposition,'/response');
  for(const args of [['affected'],['full','--scope-before','/one'],['full','--disposition'],
    ['full','--base','a','--base','b'],['full','--bypass']])assert.throws(()=>verificationOptions(args));
});

test('owner flat inventories preserve inner compiler facts and benchmark raw beyond summaries',()=>{
  const runs=mkdtempSync(join(tmpdir(),'keelume-verification-originals-')),directory=join(runs,'run');
  const architecture=join(runs,'architecture'),benchmark=join(runs,'benchmark');
  for(const path of [directory,architecture,benchmark,join(architecture,'facts'),join(benchmark,'evidence-10000')])
    mkdirSync(path);
  const fact=join(architecture,'facts/one.facts'),trace=join(benchmark,'evidence-10000/read.git.jsonl');
  for(const path of [join(directory,'command.stdout'),join(architecture,'analysis.json'),
    fact,trace,join(benchmark,'build.stdout'),join(benchmark,'build.stderr'),
    join(benchmark,'build.json'),join(benchmark,'build-receipt.json'),
    join(benchmark,'benchmark.stdout'),join(benchmark,'benchmark-summary.json'),
    ...['json','stdout','stderr'].map(ext=>join(architecture,'cargo-0.'+ext))])
    writeFileSync(path,'synthetic original\n');
  const source={files:[['fixture','x']],commit:'f'.repeat(40)};
  source.digest=hash(JSON.stringify(source.files));
  const tool_inputs={fixture:'tools'},basis=verificationBasis(source.digest,'full',verificationDigest(tool_inputs));
  const producer=join(architecture,'gate.json');
  withProducerReport(producer,{kind:'synthetic-architecture'},report=>{
    report.original_paths.push(join(architecture,'analysis.json'),fact,
      ...['json','stdout','stderr'].map(ext=>join(architecture,'cargo-0.'+ext)));
  });
  const dependencies=[...producerOriginals(producer),
    ...benchmarkRequiredOriginals(benchmark)];
  assert(dependencies.some(row=>row.path===trace));assert(dependencies.some(row=>row.path===fact));
  assert(dependencies.some(row=>row.path===join(benchmark,'build.stdout')));
  const report={schema_version:2,kind:'verification-run',source,tool_inputs,basis,execution_started:true,
    started_at_ms:10,status:'failed',pass:false,architecture:{path:'fixture summary'},
    producer_inventory_version:1,producer_reports:[producer],producer_errors:[],
    dependency_inventory_version:1,dependencies,raw_artifacts:verificationRawArtifacts(directory)};
  const path=join(directory,'verification.json');save(path,report);
  const observed=()=>observeVerificationReports(runs).find(row=>row.path===path);
  assert.equal(observed().verified,false,'legacy summaries are not confirmed results');
  assert.equal(observed().raw_availability.status,'available');
  for(const original of [trace,fact,join(benchmark,'build.stdout')]) {
    renameSync(original,original+'.retained-negative-control');
    assert.equal(observed().verified,false);
    assert.equal(observed().raw_availability.status,'missing');
    renameSync(original+'.retained-negative-control',original);
  }
  save(path,{...report,dependency_inventory_version:undefined,dependencies:[]});
  assert.equal(observed().verified,false,'legacy summary-only inventory cannot prove originals');
});

test('producer reports retain executed originals on success, command failure and integrity refusal',()=>{
  const root=mkdtempSync(join(tmpdir(),'keelume-producer-outcomes-'));
  for(const mode of ['success','command-failure','integrity-refusal']) {
    const directory=join(root,mode);mkdirSync(directory);
    const path=join(directory,'producer.json'),outer=join(directory,'outer.json');
    const run=()=>withProducerReport(outer,{kind:'caller'},parent=>{
      parent.producer_reports.push(path);
      withProducerReport(path,{kind:'direct-process'},report=>{
        producerCommand(report,process.execPath,['-e',
          `process.stdout.write("original stdout");process.stderr.write("original stderr");process.exit(${mode==='command-failure'?7:0})`]);
        if(mode==='integrity-refusal')throw Error('source integrity refusal');
      });
    });
    if(mode==='success')run();else assert.throws(run);
    const report=JSON.parse(readFileSync(path)),parent=JSON.parse(readFileSync(outer));
    assert.equal(report.pass,mode==='success');assert.equal(parent.pass,mode==='success');
    assert.equal(report.steps.length,1);assert.equal(report.steps[0].status,mode==='command-failure'?7:0);
    assert.equal(report.originals_complete,true);assert.equal(parent.originals_complete,true);
    const raw=producerOriginals(outer);
    assert(raw.some(row=>row.path===path));
    for(const stream of ['stdout','stderr']) {
      const original=report.steps[0].log+'.'+stream;
      assert(raw.some(row=>row.path===original));
      assert.equal(readFileSync(original,'utf8'),'original '+stream);
    }
    const original=report.steps[0].log+'.stdout';
    renameSync(original,original+'.preserved-negative-control');
    assert.throws(()=>producerOriginals(outer),/ENOENT|missing/);
    renameSync(original+'.preserved-negative-control',original);
  }
  const missing=join(root,'missing.json'),original=join(root,'not-produced.stdout');
  assert.throws(()=>withProducerReport(missing,{kind:'missing-original'},r=>r.original_paths.push(original)),/originals incomplete/);
  const report=JSON.parse(readFileSync(missing));
  assert.equal(report.pass,false);assert.equal(report.status,'failed');
  assert.equal(report.originals_errors[0].path,original);
  const collision=join(root,'collision.json');
  withProducerReport(collision,{kind:'log-collision'},r=>{
    const before=readFileSync(collision,'utf8');
    assert.throws(()=>producerCommand(r,process.execPath,['-e','process.exit(0)'],
      {log:collision.slice(0,-5)}),/would overwrite/);
    assert.equal(readFileSync(collision,'utf8'),before);
    assert.equal(r.steps.length,0,'refused before execution');
  });
});

test('actual producer callers preserve early process failures and post-command integrity refusals',()=>{
  // Controlled executables trigger real caller error paths, not product PASS.
  // Generated inputs and outputs stay with this bounded direct witness.
  const root=realpathSync(mkdtempSync(join(tmpdir(),'keelume-producer-callers-')));
  const rustc=execute('which',['rustc']).stdout.trim();
  const sysroot=execute(rustc,['+1.97.1','--print','sysroot']).stdout.trim();
  const compiler=join(sysroot,'bin/rustc'),q=JSON.stringify;
  const runner=join(ROOT,'tools/architecture/runner.mjs');
  const installed=join(ROOT,'tools/architecture/installed-binary.mjs');
  const check=join(ROOT,'tools/architecture/check.mjs');
  for(const mode of ['compiler-process','setup-version','installed-metadata','installed-build',
    'installed-artifact','analysis-process','analysis-facts','architecture-metadata',
    'compiler-fixtures','pure-api','main-compiler','standalone-benchmark','standalone-pilot']) {
    const directory=join(root,mode),bin=join(directory,'bin'),output=join(directory,'target');
    mkdirSync(bin,{recursive:true});mkdirSync(output);
    const reportPath=join(directory,'producer.json');
    const fakeRustc=[
      '#!'+process.execPath,
      "const {spawnSync}=require('node:child_process');const mode="+q(mode)+';',
      "if(['compiler-process','main-compiler'].includes(mode)){",
      "process.stdout.write('compiler partial stdout');process.stderr.write('compiler original failure');process.exit(7);}",
      "if(['setup-version','compiler-fixtures'].includes(mode)){",
      "process.stdout.write('release: 9.0.0\\n');process.stderr.write('controlled version mismatch');process.exit(0);}",
      'const result=spawnSync('+q(rustc)+",process.argv.slice(2),{stdio:'inherit'});process.exit(result.status??1);",
    ].join('\n');
    const pkg={id:'fixture-package',name:'keelume-cli',manifest_path:join(ROOT,'crates/keelume-cli/Cargo.toml'),
      targets:[{name:'keelume',kind:['bin'],src_path:join(ROOT,'crates/keelume-cli/src/main.rs')}]};
    const fakeCargo=[
      '#!'+process.execPath,
      "const {writeFileSync}=require('node:fs'),{join}=require('node:path');",
      'const mode='+q(mode)+',args=process.argv.slice(2);',
      "process.stderr.write('controlled '+mode+' original stderr');",
      "if(mode.startsWith('analysis-')){",
      "writeFileSync(join(process.env.KEELUME_ARCH_OUTPUT,'partial.facts'),'incomplete compiler facts\\n');",
      "process.stdout.write('analysis partial stdout');process.exit(mode==='analysis-process'?7:0);}",
      "if(mode.startsWith('standalone-')){process.stdout.write('invalid metadata JSON');process.exit(0);}",
      "if(args.includes('metadata')&&!['installed-metadata','architecture-metadata'].includes(mode)){",
      'console.log('+q(JSON.stringify({workspace_members:[pkg.id],packages:[pkg]}))+');process.exit(0);}',
      "if(mode==='installed-artifact'){console.log('{\"reason\":\"build-finished\",\"success\":true}');process.exit(0);}",
      "process.stdout.write('controlled '+mode+' partial stdout');process.exit(7);",
    ].join('\n');
    writeFileSync(join(bin,'rustc'),fakeRustc,{mode:0o755});
    writeFileSync(join(bin,'cargo'),fakeCargo,{mode:0o755});
    const driver=join(bin,'driver');
    writeFileSync(driver,'unexecuted controlled analyzer');
    const env={PATH:bin+':'+process.env.PATH,CARGO_TARGET_DIR:output,CARGO_BUILD_BUILD_DIR:output,RUSTC:compiler};
    const imports='import {setup,analyze,withProducerReport,fileHash} from '+q(runner)+';'+
      'import {prepareProductCompiler,prepareInstalledBinary} from '+q(installed)+';'+
      'import {runArchitecture,runVerificationProfile} from '+q(check)+';';
    let script,path=reportPath,args;
    if(mode==='compiler-process')script='prepareProductCompiler('+q(output)+','+q(path)+');';
    else if(mode==='setup-version')script='withProducerReport('+q(path)+",{kind:'setup-negative'},r=>setup("+q(output)+',r));';
    else if(mode.startsWith('installed-')) {
      path=join(directory,'preparation.json');
      script='prepareInstalledBinary('+q(output)+',{directory:'+q(directory)+'});';
    } else if(mode.startsWith('analysis-')) {
      path=join(directory,'analysis.json');
      script='analyze({external:'+q(output)+',driver:'+q(driver)+',compiler:'+q(compiler)+
        ',driver_digest:fileHash('+q(driver)+'),identity:{compiler:fileHash('+q(compiler)+
        ")}},{},{directory:"+q(directory)+",commands:[['check']]});";
    } else if(mode==='architecture-metadata') {
      path=join(directory,'gate.json');script='runArchitecture({directory:'+q(directory)+'});';
    } else if(mode==='main-compiler')script="runVerificationProfile({profile:'full'});";
    else if(mode==='standalone-benchmark')args=[check,'benchmark'];
    else if(mode==='standalone-pilot')args=[installed,'pilot'];
    else args=[join(ROOT,mode==='pure-api'?'tools/architecture/fixtures/pure-api.mjs':
      'tools/architecture/fixtures.mjs'),'--report',path];
    const result=execute(process.execPath,args??['--input-type=module','-e',imports+script],
      {env,log:join(directory,'caller'),allowFailure:true});
    if(mode.startsWith('standalone-')) {
      assert.notEqual(result.status,0,'public entry must refuse invalid metadata despite exit zero');
      const entry=mode==='standalone-benchmark'?JSON.parse(result.stdout.trim().split('\n').at(-1)).report:
        result.stderr.match(/^installed pilot report: (.+)$/m)?.[1];
      assert(entry,'public entry must expose its report without scanning output roots');
      const outer=JSON.parse(readFileSync(entry));
      assert.equal(outer.pass,false);assert.equal(outer.originals_complete,true);
      assert.equal(outer.producer_reports.length,1);path=outer.producer_reports[0];
      for(const raw of producerOriginals(path))
        assert(outer.required_originals.some(row=>row.path===raw.path&&row.digest===raw.digest));
    } else if(mode==='main-compiler') {
      const summary=JSON.parse(result.stdout.trim().split('\n').at(-1));
      const main=JSON.parse(readFileSync(summary.report));
      assert.equal(main.pass,false);assert.equal(main.status,'failed');assert.equal(main.execution_started,false);
      assert.equal(main.producer_errors.length,0);assert.equal(main.producer_reports.length,1);
      path=main.producer_reports[0];
      for(const raw of producerOriginals(path))
        assert(main.dependencies.some(row=>row.path===raw.path&&row.digest===raw.digest));
    } else assert.notEqual(result.status,0,mode+' must refuse');
    const report=JSON.parse(readFileSync(path)),originals=producerOriginals(path);
    assert.equal(report.pass,false,mode);assert.equal(report.status,'failed');
    assert.equal(report.originals_complete,true);
    assert(report.steps.length>0,mode+' must retain the reached command');
    for(const step of report.steps)for(const ext of ['json','stdout','stderr']) {
      const original=step.log+'.'+ext;
      assert(originals.some(row=>row.path===original),mode+' lost '+original);
    }
    if(mode.startsWith('analysis-'))
      assert(originals.some(row=>row.path===join(directory,'facts/partial.facts')));
    if(mode.startsWith('installed-')) {
      assert(originals.some(row=>row.path===join(directory,'compiler.json')));
      assert.equal(report.steps.length,mode==='installed-metadata'?1:2);
    }
    if(mode.startsWith('standalone-')||['setup-version','installed-artifact','analysis-facts','compiler-fixtures'].includes(mode))
      assert.equal(report.steps.at(-1).status,0,'successful command cannot hide integrity refusal');
    else assert.equal(report.steps.at(-1).status,7);
    const original=report.steps.at(-1).log+'.stderr';
    renameSync(original,original+'.retained-negative-control');
    assert.throws(()=>producerOriginals(path),/ENOENT|missing/);
    renameSync(original+'.retained-negative-control',original);
  }
});

test('binary integrity is checked once per unique file, without merging independent test results',()=>{
  const root=mkdtempSync(join(tmpdir(),'keelume-verification-binary-')),path=join(root,'binary');
  writeFileSync(path,'observed bytes');
  const row={binary_path:path,binary:hash('observed bytes')};
  assert.deepEqual(verifyTestBinaries([row,row,row]),{references:3,unique_binaries:1});
  assert.throws(()=>verifyTestBinaries([row,{...row,binary:'b'.repeat(64)}]),/conflicting/);
  writeFileSync(path,'changed bytes');assert.throws(()=>verifyTestBinaries([row]),/binary changed/);
});

test('public fixture runner saves real docs results and refuses undisposed repeat before execution',()=>{
  // A small explicit document-only fixture contract, not the product full suite.
  // Copy the actual coordinator/core unchanged; no alternate selection policy.
  const parent=realpathSync(mkdtempSync(join(tmpdir(),'keelume-verification-public-'))),root=join(parent,'project');
  mkdirSync(join(root,'tools/architecture'),{recursive:true});
  mkdirSync(join(root,'architecture'));mkdirSync(join(root,'docs'));
  for(const name of ['check.mjs','runner.mjs','retention.mjs','verification.mjs','installed-binary.mjs','ownership.mjs','policy.mjs'])
    copyFileSync(join(ROOT,'tools/architecture',name),join(root,'tools/architecture',name));
  copyFileSync(join(ROOT,'architecture/rules.json'),join(root,'architecture/rules.json'));
  copyReferenceParser(root);
  const fixtureMapping={schema_version:1,components:[{id:'documents',paths:[{kind:'directory',path:'docs'}],
    owners:[],consumers:[],quick:['docs'],affected:[]}],witnesses:[command('docs')],full:['docs']};
  save(join(root,'tools/architecture/verification.json'),fixtureMapping);
  writeFileSync(join(root,'docs/note.md'),'# Initial\n');
  const git=(...args)=>execute('git',args,{cwd:root}).stdout.trim();
  git('init','-q');git('config','user.name','Verification fixture');git('config','user.email','fixture@example.invalid');
  git('add','.');git('commit','-qm','fixture source');
  const base=git('rev-parse','HEAD'),output=join(parent,'output');
  writeFileSync(join(root,'docs/note.md'),'# Actual change\n');
  const run=(...args)=>{
    const result=execute(process.execPath,[join(root,'tools/architecture/check.mjs'),'check',...args],{
      cwd:root,env:{CARGO_TARGET_DIR:output,CARGO_BUILD_BUILD_DIR:output},allowFailure:true});
    const summary=JSON.parse(result.stdout.trim().split('\n').at(-1));
    return {result,summary,report:summary.report?JSON.parse(readFileSync(summary.report)):summary};
  };
  const inspect=run('quick','--base',base,'--inspect');
  assert.equal(inspect.report.execution,'not_run');assert.equal(inspect.report.pass,false);
  assert.equal(inspect.report.head,base);
  assert.equal(inspect.report.source_identity,'not_acquired');
  assert.equal(inspect.report.source,undefined);
  const bound=run('quick','--base',base,'--inspect-source');
  assert.deepEqual(bound.report.plan,inspect.report.plan);
  assert.equal(bound.report.source.digest,sourceIdentity(root).digest);
  const quick=run('quick','--base',base);
  assert.equal(quick.result.status,0);assert.equal(quick.report.pass,true);
  assert.equal(quick.report.compiler,null);assert.equal(quick.report.steps.length,0);
  assert.equal(quick.report.results.length,1);assert.equal(quick.report.documents.rows[0].status,'checked');
  assert.deepEqual(quick.report.selection.witnesses,inspect.report.plan.witnesses);
  const first=run('full','--base',base);assert.equal(first.result.status,0);
  const refused=run('full','--base',base);
  assert.equal(refused.result.status,1);assert.equal(refused.report.status,'refused');
  assert.equal(refused.report.execution_started,false);assert.equal(refused.report.results.length,0);
  const response=join(parent,'disposition.json');
  save(response,{schema_version:1,trigger_digest:refused.report.repeat.trigger.digest,
    basis_digest:refused.report.basis.digest,purpose:'sample',question:'Can a fresh identical document check repeat?',
    next_step:'Run the same document fixture and keep both original reports.'});
  const resampled=run('full','--base',base,'--disposition',response);
  assert.equal(resampled.result.status,0);assert.equal(resampled.report.execution_started,true);
  const stale=run('full','--base',base,'--disposition',response);
  assert.equal(stale.result.status,1);assert.match(stale.report.error,/stale disposition/);
  writeFileSync(join(root,'docs/note.md'),'# Broken\n[missing](missing.md)\n');
  const failed=run('quick','--base',base);
  assert.equal(failed.result.status,1);assert.equal(failed.report.pass,false);
  assert.match(failed.report.error,/missing document link/);
});

test('public governance selection preserves real document checks, full baselines and source drift refusal',()=>{
  // The real coordinator and acquisition code run in a tiny Git fixture.
  // Its format executable is controlled only to cause a deterministic source
  // change between the existing before/after checks; this is not product full.
  const parent=realpathSync(mkdtempSync(join(tmpdir(),'keelume-governance-selection-')));
  const root=join(parent,'project'),bin=join(parent,'bin'),output=join(parent,'output');
  for(const directory of ['tools/architecture','architecture','docs',
    '.cpb/tasks/T/revisions','skills/keelume/references'])
    mkdirSync(join(root,directory),{recursive:true});
  mkdirSync(bin);
  for(const name of ['check.mjs','runner.mjs','retention.mjs','verification.mjs','installed-binary.mjs','ownership.mjs','policy.mjs'])
    copyFileSync(join(ROOT,'tools/architecture',name),join(root,'tools/architecture',name));
  copyFileSync(join(ROOT,'architecture/rules.json'),join(root,'architecture/rules.json'));
  copyReferenceParser(root);
  const baseline=[
    'README.md','skills/keelume/SKILL.md',
    'skills/keelume/references/governance-workflow.md',
    'skills/keelume/references/recovery-and-handoff.md',
    'skills/keelume/references/engineering-guidance.md',
  ];
  for(const path of baseline)writeFileSync(join(root,path),'# Product document baseline\n');
  const fixtureMapping={schema_version:1,governance_provenance_consumers:['ordinary-docs'],
    full_documents:baseline,components:[{id:'ordinary-docs',paths:[{kind:'directory',path:'docs'}],
      owners:[],consumers:[],quick:['docs'],affected:['fmt']}],
    witnesses:[command('docs'),command('fmt')],full:['docs','fmt']};
  save(join(root,'tools/architecture/verification.json'),fixtureMapping);
  writeFileSync(join(root,'docs/note.md'),'# Initial\n');
  const events='.cpb/events.jsonl',revision='.cpb/tasks/T/revisions/2.md';
  writeFileSync(join(root,events),'synthetic original event bytes\n');
  writeFileSync(join(bin,'cargo'),[
    '#!'+process.execPath,
    "const {appendFileSync}=require('node:fs');",
    "if(JSON.stringify(process.argv.slice(2))!==JSON.stringify(['+1.97.1','fmt','--all','--check']))process.exit(9);",
    "if(process.env.KEELUME_FIXTURE_DRIFT)appendFileSync(process.env.KEELUME_FIXTURE_DRIFT,'changed during execution\\n');",
    "process.stdout.write('controlled fixture format execution\\n');",
  ].join('\n'),{mode:0o755});
  const git=(...args)=>execute('git',args,{cwd:root}).stdout.trim();
  git('init','-q');git('config','user.name','Verification fixture');
  git('config','user.email','fixture@example.invalid');
  git('config','core.excludesFile','/dev/null');
  git('add','.');git('commit','-qm','governance selection fixture baseline');
  const base=git('rev-parse','HEAD');
  const run=(profile,{inspect=false,target=output,drift=null,fixedBase=base}={})=>{
    const result=execute(process.execPath,[join(root,'tools/architecture/check.mjs'),
      'check',profile,'--base',fixedBase,...(inspect?['--inspect']:[])],{
      cwd:root,env:{CARGO_TARGET_DIR:target,CARGO_BUILD_BUILD_DIR:target,KEELUME_FIXTURE_DRIFT:drift,
        PATH:bin+':'+process.env.PATH},allowFailure:true});
    assert(result.stdout.trim(),result.stderr);
    const summary=JSON.parse(result.stdout.trim().split('\n').at(-1));
    return {result,report:summary.report?JSON.parse(readFileSync(summary.report)):summary};
  };
  writeFileSync(join(root,events),'synthetic changed event bytes\n');
  // Deliberately not valid Markdown or canonical data: role classification
  // must not pretend to validate authority or inspect this as a product doc.
  const revisionBytes='~~~text\nsynthetic provenance without a closing fence\n';
  writeFileSync(join(root,revision),revisionBytes);
  const only=run('affected',{target:null});
  assert.equal(only.result.status,0,only.result.stderr);
  assert.equal(only.report.status,'provenance_only');
  assert.equal(only.report.execution,'not_run');assert.equal(only.report.pass,false);
  assert.deepEqual(only.report.plan.witnesses,[]);
  assert.equal(existsSync(output),false,'non-execution must precede output/prerequisite preparation');
  for(const path of [events,revision])
    assert(only.report.source.files.some(row=>row[0]===path),'source identity lost '+path);

  const full=run('full');
  assert.equal(full.result.status,0,full.report.error??full.result.stderr);
  assert.equal(full.report.pass,true);assert.equal(full.report.execution_started,true);
  assert.equal(full.report.selection.effective_profile,'full');
  assert.equal(full.report.documents.selection.kind,'full_baseline');
  assert.deepEqual(full.report.documents.selection.paths,baseline);
  assert.deepEqual(full.report.documents.rows.map(row=>row.path),[...baseline].sort());
  assert(full.report.documents.rows.every(row=>row.status==='checked'));
  assert.equal(full.report.results.length,2);

  const externalHistory=join(parent,'retired-history','missing.md');
  writeFileSync(join(root,'docs/note.md'),'# Changed\n[Revision](../'+revision+')\n'+
    '[Historical locator](<'+externalHistory+'>)\n');
  const mixed=run('quick');
  assert.equal(mixed.result.status,0,mixed.report.error??mixed.result.stderr);
  assert.equal(mixed.report.pass,true);
  assert.equal(mixed.report.selection.effective_profile,'quick');
  assert.equal(mixed.report.documents.selection.kind,'changed_documents');
  assert.deepEqual(mixed.report.documents.rows.map(row=>row.path),['docs/note.md']);
  assert.equal(mixed.report.documents.rows[0].links[0].target,join(root,revision));
  assert.equal(mixed.report.documents.rows[0].links[0].status,'checked');
  assert.deepEqual(mixed.report.documents.rows[0].links[1],{
    link:externalHistory,target:externalHistory,status:'external_locator_unchecked',
  });
  assert.deepEqual(mixed.report.documents.limits,verifyDocuments(['docs/note.md'],root).limits);
  assert.equal(mixed.report.results.length,1);
  writeFileSync(join(root,events),'another observed governance version\n');
  const changedSource=run('quick');
  assert.equal(changedSource.report.pass,true);
  assert.notEqual(changedSource.report.source.digest,mixed.report.source.digest);
  assert.notEqual(changedSource.report.selection.executions[0].identity,
    mixed.report.selection.executions[0].identity);

  unlinkSync(join(root,revision));
  const missingLink=run('quick');
  assert.equal(missingLink.result.status,1);assert.equal(missingLink.report.pass,false);
  assert.match(missingLink.report.error,/missing document link/);
  writeFileSync(join(root,revision),revisionBytes);
  git('add',revision);
  writeFileSync(join(root,revision),revisionBytes+'unstaged change\n');
  const mixedStatuses=run('affected',{inspect:true,target:null});
  assert.equal(mixedStatuses.report.plan.effective_profile,'full');
  assert.deepEqual(mixedStatuses.report.plan.classifications.find(row=>row.path===revision).statuses,['A','M']);
  git('add',revision);

  const drift=run('affected',{drift:join(root,events)});
  assert.equal(drift.result.status,1);assert.equal(drift.report.pass,false);
  assert.equal(drift.report.selection.effective_profile,'affected');
  assert.equal(drift.report.results.length,2);
  assert(drift.report.results.every(row=>row.status==='passed'));
  assert(drift.report.completion.failures.includes('source_drift'));
  assert.notEqual(drift.report.source.digest,drift.report.final_source.digest);

  // Commit an intentionally incomplete synthetic baseline so the missing
  // declared file is not a changed-document deletion. Full must check it.
  const missing=baseline.at(-1);unlinkSync(join(root,missing));
  git('add','.');git('commit','-qm','fixture with a missing declared full document');
  const missingBase=git('rev-parse','HEAD'),committedEvents=readFileSync(join(root,events),'utf8');
  writeFileSync(join(root,events),'governance change over incomplete fixture baseline\n');
  const missingBaseline=run('full',{fixedBase:missingBase});
  assert.equal(missingBaseline.result.status,1);assert.equal(missingBaseline.report.pass,false);
  assert.equal(missingBaseline.report.documents.selection.kind,'full_baseline');
  assert(missingBaseline.report.documents.rows.some(row=>row.path===missing&&row.status==='deleted'));
  assert.match(missingBaseline.report.error,/missing full documentation baseline file/);

  // A sole existing revision modification remains unknown and selects full.
  // Its Markdown check is additional; it cannot hide a missing product baseline.
  writeFileSync(join(root,events),committedEvents);
  writeFileSync(join(root,revision),'# Modified existing governance revision\n');
  const revised=run('affected',{fixedBase:missingBase});
  assert.deepEqual(revised.report.diff.changes,[{status:'M',paths:[revision]}]);
  assert.equal(revised.report.selection.effective_profile,'full');
  assert.equal(revised.result.status,1);assert.equal(revised.report.pass,false);
  assert.equal(revised.report.documents.selection.kind,'full_baseline');
  assert.deepEqual(revised.report.documents.selection.inputs.find(row=>row.path===revision).reasons,
    ['changed_governance_markdown']);
  assert.deepEqual(revised.report.documents.selection.inputs.find(row=>row.path===missing).reasons,
    ['full_documentation_baseline']);
  assert(revised.report.documents.rows.some(row=>row.path===revision&&row.status==='checked'));
  assert(revised.report.documents.rows.some(row=>row.path===missing&&row.status==='deleted'));
  assert.match(revised.report.error,/missing full documentation baseline file/);
});

test('public real Rust profiles execute distinct selections with shared prerequisites and retained results',()=>{
  // Qualify the unchanged public runner, not a substitute product portfolio or
  // architecture DAG. The fixture's only change is its small policy function.
  const parent=realpathSync(mkdtempSync(join(tmpdir(),'keelume-verification-rust-'))),root=join(parent,'project');
  for(const dir of ['tools/architecture','architecture','src'])mkdirSync(join(root,dir),{recursive:true});
  const modules=['check.mjs','runner.mjs','retention.mjs','verification.mjs','installed-binary.mjs','ownership.mjs','policy.mjs'];
  const runnerInputs=modules.map(name=>{
    const source=readFileSync(join(ROOT,'tools/architecture',name));
    copyFileSync(join(ROOT,'tools/architecture',name),join(root,'tools/architecture',name));
    assert.equal(hash(readFileSync(join(root,'tools/architecture',name))),hash(source));
    return {name,digest:hash(source)};
  });
  copyReferenceParser(root);
  writeFileSync(join(root,'Cargo.toml'),'[package]\nname="rf008-selection"\nversion="0.0.0"\nedition="2024"\n');
  writeFileSync(join(root,'Cargo.lock'),'version=4\n[[package]]\nname="rf008-selection"\nversion="0.0.0"\n');
  copyFileSync(join(ROOT,'rust-toolchain.toml'),join(root,'rust-toolchain.toml'));
  const policy=operator=>'pub fn permits(value: i32) -> bool { value '+operator+' 0 }\n'+
    '#[test] fn allow() { assert!(permits(1)); println!("POLICY_STDOUT"); }\n'+
    '#[test] fn deny() { assert!(!permits(-1)); eprintln!("POLICY_STDERR"); }\n';
  writeFileSync(join(root,'src/policy.rs'),policy('>'));
  writeFileSync(join(root,'src/lib.rs'),'pub mod policy;\n'+
    '#[cfg(test)] mod consumer { #[test] fn commit() { assert!(crate::policy::permits(1)); println!("CONSUMER_STDOUT"); } }\n'+
    '#[test] fn independent() { assert!(!policy::permits(-1)); println!("INDEPENDENT_STDOUT"); }\n');
  const id='rf008-selection/lib/rf008_selection',config=id+'/test/debug';
  const fixtureRules={schema_version:1,compiler:PIN,targets:[{id,package:'rf008-selection',
    package_id:'workspace:["rf008-selection","0.0.0","Cargo.toml"]',package_version:'0.0.0',
    manifest:'Cargo.toml',kind:'lib',name:'rf008_selection',crate_name:'rf008_selection',src:'src/lib.rs',
    test:true,doctest:true,features:{},disposition:'analyze',owners:[{id:'policy-owner'},{id:'consumer-owner'}]}],
    configurations:[{id:config,target:id,test:true,profile:'debug'}]};
  const witness=(name,prefix)=>({id:name,kind:'nextest',target:id,configuration:config,
    name_prefix:prefix,prerequisites:['compiler']});
  save(join(root,'architecture/rules.json'),fixtureRules);
  save(join(root,'tools/architecture/verification.json'),{schema_version:1,
    components:[{id:'policy',paths:[{kind:'file',path:'src/policy.rs'}],owners:['policy-owner'],
      consumers:['consumer'],quick:['pure','same-pure'],affected:[]},
    {id:'consumer',paths:[{kind:'file',path:'src/lib.rs'}],owners:['consumer-owner'],
      consumers:[],quick:['consumer'],affected:[]}],
    witnesses:[witness('pure','policy::'),witness('same-pure','policy::'),witness('consumer','consumer::'),
      {id:'all',kind:'all_debug_tests',prerequisites:['compiler']}],full:['all']});
  const git=(...args)=>execute('git',args,{cwd:root}).stdout.trim();
  git('init','-q');git('config','user.name','Verification fixture');git('config','user.email','fixture@example.invalid');
  git('add','.');git('commit','-qm','fixture policy baseline');
  const base=git('rev-parse','HEAD'),output=join(parent,'output');
  writeFileSync(join(root,'src/policy.rs'),policy('>='));
  const records=[];
  const run=(profile,inspect=false)=>{
    const log=join(parent,profile+'-'+records.length);
    const result=execute(process.execPath,[join(root,'tools/architecture/check.mjs'),'check',profile,
      '--base',base,...(inspect?['--inspect-source']:[])],{cwd:root,log,
      env:{CARGO_TARGET_DIR:output,CARGO_BUILD_BUILD_DIR:output,RUSTUP_TOOLCHAIN:PIN.release},allowFailure:true});
    const summary=JSON.parse(result.stdout.trim().split('\n').at(-1));
    const report=summary.report?JSON.parse(readFileSync(summary.report)):summary;
    records.push({profile,inspect,log,status:result.status,report:summary.report??null});
    save(join(parent,'qualification.json'),{source:sourceIdentity(),runner_inputs:runnerInputs,base,records,
      scope:'Real Git/nextest fixture only; normal product inventory and cumulative full are separate required evidence.'});
    return {result,report};
  };
  for(const [profile,names] of [
    ['quick',['policy::allow','policy::deny']],
    ['affected',['consumer::commit','policy::allow','policy::deny']],
    ['full',['consumer::commit','independent','policy::allow','policy::deny']],
  ]) {
    const inspected=run(profile,true),{result,report}=run(profile);
    assert.equal(inspected.report.execution,'not_run');assert.equal(inspected.report.pass,false);
    assert.equal(result.status,0,report.error??result.stderr);assert.equal(report.pass,true);
    assert.equal(report.source.digest,inspected.report.source.digest);
    assert.deepEqual(report.selection.witnesses,inspected.report.plan.witnesses);
    assert.equal(report.selection.effective_profile,profile);
    assert.deepEqual(report.selection.executions.map(row=>row.name).sort(),names);
    assert.equal(report.results.length,names.length);assert(report.results.every(row=>row.status==='passed'));
    assert(report.selection.scheduled_count>report.selection.unique_execution_count);
    assert.deepEqual(report.selection.prerequisites,['compiler']);assert.equal(report.producer_reports.length,2);
    assert.equal(report.reference_parser.inputs.length,5);
    for(const name of ['parser-inventory','parser-run-plan','parser-results']) {
      const frame=report.parser_inputs.frames.find(row=>row.name===name+'.request');
      assert(frame?.native_complete&&frame.length>0&&/^[a-f0-9]{64}$/.test(frame.digest));
      assert.throws(()=>readParserInput(report.parser_inputs,report.input_generation,frame.name),/sealed/);
      assert(readFileSync(report.parser_inputs.path).length<frame.offset+frame.length);
    }
    for(const name of ['cargo-metadata','nextest-binaries','nextest-list','nextest-run'])
      assert.equal(report.steps.filter(step=>step.log.endsWith('/'+name)).length,1,name);
    const raw=report.raw_artifacts.filter(row=>/nextest-run\.(stdout|stderr)$/.test(row.path));
    assert.equal(raw.length,2);
    for(const row of raw) assert.equal(readFileSync(row.path).length,0);
    // The caller's live diagnostic stream observed the actual test markers.
    const text=result.stderr;
    for(const marker of ['POLICY_STDOUT','POLICY_STDERR',...(profile!=='quick'?['CONSUMER_STDOUT']:[]),
      ...(profile==='full'?['INDEPENDENT_STDOUT']:[])])assert(text.includes(marker),marker);
    assert(!text.includes('CONSUMER_STDOUT')||profile!=='quick');
    assert(!text.includes('INDEPENDENT_STDOUT')||profile==='full');
    assert.equal(observeVerificationReports(join(output,'verification-runs')).find(row=>
      row.report?.source.digest===report.source.digest&&row.report?.selection?.effective_profile===profile)?.verified,true);
  }
  writeFileSync(join(root,'src/policy.rs'),policy('<'));
  const failed=run('quick');
  assert.notEqual(failed.result.status,0);assert.equal(failed.report.pass,false);
  assert.equal(failed.report.results.filter(row=>row.status==='failed').length,2);
  assert.deepEqual(failed.report.producer_errors,[]);
  assert.equal(observeVerificationReports(join(output,'verification-runs')).find(row=>
    row.path===records.at(-1).report)?.verified,true);
  const reportPath=records.at(-1).report,digest=hash(readFileSync(reportPath));
  for(const frame of failed.report.parser_inputs.frames) {
    const bytes=readParserInput(failed.report.parser_inputs,failed.report.input_generation,frame.name);
    assert.equal(bytes.length,frame.length);assert.equal(hash(bytes),frame.digest);
    assert.equal(JSON.parse(bytes.subarray(0,bytes.indexOf(10))).kind,'nextest_parser_request');
  }
  const streams=failed.report.steps.at(-1).captured_streams;
  for(const member of Object.values(streams))assert.equal(hash(readFileSync(member.path)),member.digest);
  assert.equal(retirePublishedParserInputs(reportPath,digest).status,'held');
  const claim=acquireRunGeneration(failed.report.input_generation);
  assert.equal(claim.status,'acquired');
  const response=execute(process.execPath,[join(root,'tools/architecture/check.mjs'),'close-parser-diagnosis',reportPath,digest],{cwd:root});
  assert.equal(JSON.parse(response.stdout).reason,'active reader');
  const first=failed.report.parser_inputs.frames[0];
  assert.equal(hash(readParserInput(failed.report.parser_inputs,failed.report.input_generation,first.name)),first.digest);
  closeSync(claim.fd);
  writeFileSync(join(root,'src/policy.rs'),policy('>='));
  const repeat=run('full');
  assert.equal(repeat.report.status,'refused');assert.equal(repeat.report.repeat.allowed,false);
  const recovered=repeat.report.prior_reports.find(row=>row.path===reportPath);
  assert.equal(recovered.parser_input_retirement.status,'retired');assert(recovered.parser_input_retirement.released>0);
  for(const row of recovered.parser_input_retirement.native_streams.retained) {
    assert.equal(row.owner,'failed-command-diagnosis');
    assert.equal(hash(readFileSync(row.source_reference)),row.source_digest);
    assert.equal(changeNativeSource('release-native-source',reportPath,digest,row.source_reference,row.source_digest,
      row.owner,row.release_condition).status,'released');
  }
  assert.equal(hash(readFileSync(reportPath)),digest);
  const failedAgain=observeVerificationReports(join(output,'verification-runs')).find(row=>row.path===reportPath);
  assert.equal(failedAgain.raw_availability.parser_inputs.status,'retired');
  assert.equal(failedAgain.result_status,'failed');assert.equal(failedAgain.digest,digest);
  for(const member of Object.values(streams)) {
    assert.equal(readFileSync(member.path).length,0);
    assert.equal(failedAgain.raw_availability.observations.find(row=>row.path===member.path).status,'retired');
  }
  console.log('RF008 real Rust profile evidence: '+join(parent,'qualification.json'));
});

test('actual Git facts retain committed, staged, unstaged and untracked changes',()=>{
  const root=mkdtempSync(join(tmpdir(),'keelume-verification-git-'));
  const git=(...args)=>execute('git',args,{cwd:root}).stdout.trim();
  git('init','-q');git('config','user.name','Verification fixture');
  git('config','user.email','fixture@example.invalid');
  mkdirSync(join(root,'docs'));mkdirSync(join(root,'src'));
  writeFileSync(join(root,'docs/note.md'),'# Before\n');
  writeFileSync(join(root,'src/old name.rs'),'// fixture\n');
  writeFileSync(join(root,'delete.md'),'# Deleted\n');
  git('add','.');git('commit','-qm','fixture base');
  const base=git('rev-parse','HEAD');
  writeFileSync(join(root,'docs/note.md'),'# Committed\n');
  git('add','docs/note.md');git('commit','-qm','fixture change');
  renameSync(join(root,'src/old name.rs'),join(root,'src/new\nname.rs'));git('add','src');
  unlinkSync(join(root,'delete.md'));writeFileSync(join(root,'untracked.md'),'# New\n');
  const facts=verificationInputs(base,root),paths=facts.changes.flatMap(row=>row.paths);
  for(const path of ['docs/note.md','src/old name.rs','src/new\nname.rs','delete.md','untracked.md'])
    assert(paths.includes(path),path);
  assert.equal(facts.source.commit,git('rev-parse','HEAD'));
  assert.throws(()=>verificationInputs('HEAD',root),/fixed full base/);
  // Retain this small source/diff fixture; no historical evidence is removed.
});

test('ordinary documents receive real structure/link checks, not an empty success',()=>{
  const root=mkdtempSync(join(tmpdir(),'keelume-verification-doc-'));
  writeFileSync(join(root,'target.md'),'# Target\n');
  writeFileSync(join(root,'note.md'),'# Note\n\n[Target](target.md)\n\n~~~text\n[example](not-a-live-link)\n~~~\n');
  assert.equal(verifyDocuments(['note.md'],root).rows[0].links.length,1);
  writeFileSync(join(root,'note.md'),'# Note\n\n[Missing](missing.md)\n');
  assert.throws(()=>verifyDocuments(['note.md'],root),/missing document link/);
  writeFileSync(join(root,'note.md'),'# Note\n\n~~~text\nunclosed\n');
  assert.throws(()=>verifyDocuments(['note.md'],root),/unclosed Markdown fence/);
  assert.throws(()=>verifyDocuments([],root),/zero documentation witnesses/);
});

test('document links distinguish lexical checkout targets from external locators',t=>{
  const parent=realpathSync(mkdtempSync(join(tmpdir(),'keelume-document-boundary-')));
  t.after(()=>rmSync(parent,{recursive:true,force:true}));
  const root=join(parent,'checkout');mkdirSync(root);
  writeFileSync(join(root,'target.md'),'# Target\n');
  const inspect=links=>{
    writeFileSync(join(root,'note.md'),'# Note\n'+
      links.map((link,index)=>'[Link '+index+'](<'+link+'>)').join('\n')+'\n');
    return verifyDocuments(['note.md'],root+'/').rows[0].links;
  };
  const local=inspect(['target.md#section','%74arget.md:2',root]);
  assert.deepEqual(local.map(row=>row.status),['checked','checked','checked']);
  assert.deepEqual(local.map(row=>row.target),[join(root,'target.md'),join(root,'target.md'),root]);
  const sibling=join(parent,'checkout-sibling','missing.md');
  const external=inspect([sibling,'../missing.md','%2E%2E/encoded-missing.md']);
  assert(external.every(row=>row.status==='external_locator_unchecked'));
  assert.deepEqual(external.map(row=>row.target),[
    sibling,join(parent,'missing.md'),join(parent,'encoded-missing.md'),
  ]);
  for(const missing of ['missing.md',join(root,'missing.md'),'%6Dissing.md','sub/../missing.md'])
    assert.throws(()=>inspect([missing]),/missing document link/);
  assert.throws(()=>verifyDocuments(['../outside.md'],root),/document outside checkout/);

  // Preserve existing follow-symlink existence semantics; lexical scope is
  // neither a realpath boundary nor permission to consume external evidence.
  const outside=join(parent,'outside.md');
  symlinkSync(outside,join(root,'alias.md'));
  assert.throws(()=>inspect(['alias.md']),/missing document link/);
  writeFileSync(outside,'# Outside\n');
  assert.equal(inspect(['alias.md'])[0].status,'checked');
  const outsideAlias=join(parent,'outside-alias.md');
  symlinkSync(join(root,'target.md'),outsideAlias);
  assert.equal(inspect([outsideAlias])[0].status,'external_locator_unchecked');
});
