import test, {after} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,mkdtempSync,mkdirSync,writeFileSync,symlinkSync,rmSync,realpathSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {releaseStoreWitnessCommand,verifyReleaseStoreWitness,verifyReleaseBenchmark,
  selectBenchmarkExecutable,verifyBenchmarkRunPath,benchmarkRuntimeMemory,benchmarkOptions,releaseBenchmarkCommand,
  verifyNG003Benchmark,verifyNG003ReviewScale,verifyNG003RFDeclarationProbe,benchmarkRequiredOriginals,
  verifyNG003RFHistoryCuts,verifyNG003RFHistoryMutation,verifyNG003RFReviewHistory,verifyNG003RFFirstFeedback,
  verifyNG003RFCountTransition,verifyNG003RFCountHistory} from '../check.mjs';
import {ROOT,PIN,fileHash,hash,json,save,withProducerReport,producerOriginals,analyze,parseFacts,readArchitectureAnalysis} from '../runner.mjs';

test('analysis manifest binds the complete compiler facts used by its parent and standalone reader',()=>{
  const directory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-analysis-facts-')));
  const originalPath=process.env.PATH;
  try {
    const input=join(directory,'probe.rs'),driver=join(directory,'driver');
    writeFileSync(input,'pub fn probe() {}');writeFileSync(driver,'synthetic compiler');
    const encode=rows=>rows.map(([tag,...fields])=>[tag,...fields.map(value=>Buffer.from(value).toString('hex'))].join('\t')).join('\n')+'\n';
    const body=encode([['CWD',directory],['ARGS','--crate-name','probe','probe.rs'],
      ['CONFIG','true','false',PIN.host],['CFG','feature','quote"▣','true'],['CFG_COUNT','1'],
      ['NODE','probe'],['ORIGIN_SCHEMA','1'],['DEFINITION_COUNT','1'],
      ['DEFINITION','1','probe::probe','probe','Fn','root'],['EDGE_COUNT','0'],
      ['SOURCE','probe.rs','sha256='+fileHash(input),'sha256='+fileHash(input)],
      ['INPUT','./probe.rs','sha256='+fileHash(input)],['ENV_INPUT','NAME','sensitive example','true'],
      ['LATE_PASS_FINISHED'],['COMPILER_FINISHED']]);
    writeFileSync(join(directory,'cargo'),'#!'+process.execPath+'\n'+
      "const fs=require('node:fs'),env=process.env;\n"+
      "const run=['KEELUME_ARCH_RUN','KEELUME_ARCH_SOURCE','KEELUME_ARCH_RULES'].map(k=>Buffer.from(env[k]).toString('hex'));\n"+
      "fs.writeFileSync(env.KEELUME_ARCH_OUTPUT+'/one.facts','RUN\\t'+run.join('\\t')+'\\n'+"+JSON.stringify(body)+");\n",{mode:0o700});
    process.env.PATH=directory+':'+originalPath;
    const child=join(directory,'analysis.json'),parent=join(directory,'gate.json');
    const acquired=withProducerReport(parent,{kind:'synthetic-parent'},outer=>{
      outer.producer_reports.push(child);
      return analyze({external:directory,compiler:driver,driver,driver_digest:fileHash(driver),
        identity:{compiler:fileHash(driver)}},{},{directory,root:join(ROOT,'tools/architecture/fixtures'),commands:[['check']]});
    });
    const manifest=json(child),fact=acquired.results[0].path;
    assert.equal(manifest.invocations,1);assert.equal(Object.hasOwn(manifest,'results'),false);
    assert.deepEqual(readArchitectureAnalysis(child),JSON.parse(JSON.stringify(acquired)));
    assert.deepEqual(acquired.results[0].cfg,[['feature','quote"▣']]);
    assert.deepEqual(acquired.results[0].features,['feature="quote\\"▣"']);
    assert.deepEqual(acquired.results[0].inputs,[{path:input,digest:fileHash(input)},{path:input,digest:fileHash(input)}]);
    assert.deepEqual(acquired.results[0].environment_inputs,[{key:'NAME',value_hash:hash('sensitive example'),present:true}]);
    assert(!readFileSync(child,'utf8').includes('sensitive example'));
    for(const original of producerOriginals(child))
      assert(json(parent).required_originals.some(row=>row.path===original.path&&row.digest===original.digest&&row.bytes===original.bytes));
    const legacy=join(directory,'legacy.json');
    const inline={steps:[{status:0,signal:null},{status:0,signal:null}],results:acquired.results};
    writeFileSync(legacy,JSON.stringify(inline));
    assert.deepEqual(readArchitectureAnalysis(legacy).results,acquired.results);
    const finished={...inline,producer_schema:1,pass:true,status:'completed',originals_complete:true};
    writeFileSync(legacy,JSON.stringify(finished));
    assert.deepEqual(readArchitectureAnalysis(legacy).results,acquired.results);
    for(const failed of [{pass:false},{status:'running'},{status:'failed'},{originals_complete:false}]) {
      writeFileSync(legacy,JSON.stringify({...finished,...failed}));
      assert.throws(()=>readArchitectureAnalysis(legacy),/incomplete architecture producer/);
    }
    writeFileSync(input,'changed source');
    assert.throws(()=>parseFacts(fact),/input digest mismatch/);
    assert.deepEqual(readArchitectureAnalysis(child),JSON.parse(JSON.stringify(acquired)));
    for(const edit of [{invocations:2},{original_paths:[]},{analysis_schema:3},{nonce:'other'}]) {
      writeFileSync(legacy,JSON.stringify({...manifest,...edit}));
      assert.throws(()=>readArchitectureAnalysis(legacy));
    }
    writeFileSync(fact,'changed facts');
    assert.throws(()=>readArchitectureAnalysis(child),/drifted/);
    assert.throws(()=>producerOriginals(parent),/drifted/);
    const failed=join(directory,'failed.json');
    assert.throws(()=>withProducerReport(failed,{},report=>{
      report.required_originals.push({path:fact,digest:fileHash(fact),bytes:13});
      report.original_paths.push(fact);
      writeFileSync(fact,'drifted after parsing');
    }),/originals incomplete/);
    assert.equal(json(failed).status,'failed');assert.equal(json(failed).originals_complete,false);
  } finally {process.env.PATH=originalPath;rmSync(directory,{recursive:true,force:true});}
});

// Small arithmetic originals only. These controls do not manufacture 100k
// execution evidence or substitute for the existing release behavior tests.
function rfHistoryCutsFixture() {
  const cut=n=>({generation_id:'synthetic-generation',last_sequence:n,last_digest:`event-${n}`,byte_boundary:100*n});
  const actual=(generated,publicEvents)=>({generated_events:generated,public_new_work_package_events:publicEvents,
    generated_event_bytes:100*generated,public_event_bytes:100*publicEvents,generated_artifact_bytes:0,public_artifact_bytes:0});
  const lanes=['plan_query','work_package_query','preparation_context','review_packet','operation_exact','operation_missing'];
  const snapshot=(n,generated,publicEvents)=>({observation:{stage:'target_cut_complete',cut:cut(n),sample_events:0,
    actual:actual(generated,publicEvents),metrics:Object.fromEntries(lanes.map(lane=>[lane,{status:'measured',
      samples_ns:[7],p50_ns:7,p95_ns:null,max_ns:7,errors:[],output_bytes:[31]}]))}});
  return {readable_sampling:'first-and-target-cuts-v1',
    timing_contract:'sample-readable-nonsample-mutation-historical-exact-v1',
    distribution:{current_plan_work_packages:1000,retained_work_package_tracks:1,event_route:'work_package_review_correct'},
    history_targets:[10000,100000],sample_events:0,seed_cut:cut(20),
    first_correction:{stage:'first_legal_public_correction_complete',cut:cut(21),actual:actual(0,1),
      request_bytes:31,event_bytes:100,readable_output_bytes:79,wall_ns:7},
    target_cuts:[snapshot(10000,9969,11),snapshot(100000,99881,99)],
    final_cut:cut(100000),actual:actual(99881,99)};
}

test('RF review history is one closed collect-only workload, not numeric scale knobs',()=>{
  assert.deepEqual(benchmarkOptions(['--suite','ng003','--collect','--workload','rf-review-history']),
    {suite:'ng003',mode:'collect',workload:'rf-review-history'});
  for(const args of [['--workload','rf-review-history'],['--suite','ng003','--workload','rf-review-history'],
    ['--suite','rf','--collect','--workload','rf-review-history'],
    ['--suite','ng003','--collect','--workload','rf-review-history','--events','100000'],
    ['--suite','ng003','--collect','--workload','rf-review-history','--workload','rf-review-history']])
    assert.throws(()=>benchmarkOptions(args));
  assert.deepEqual(benchmarkOptions([]),{suite:'ng003',mode:'strict'});
});

test('RF history cut accounting includes seed and bridges and does not claim p95',()=>{
  assert.deepEqual(verifyNG003RFHistoryCuts(rfHistoryCutsFixture()),{target_cuts:[10000,100000],sample_events:0});
  const controls=[
    w=>{delete w.readable_sampling;},
    w=>{w.readable_sampling='every-bridge';},
    w=>{delete w.timing_contract;},
    w=>{w.timing_contract='all-complete-readable';},
    w=>{w.distribution.current_plan_work_packages=1;},
    w=>{w.distribution.retained_work_package_tracks=1000;},
    w=>{w.distribution.event_route='scale.noop.v1';},
    w=>{w.first_correction.cut.last_sequence++;},
    w=>{w.first_correction.readable_output_bytes=0;},
    w=>{w.target_cuts[0].observation.cut.last_sequence=9999;},
    w=>{w.target_cuts[0].observation.actual.generated_events+=20;},
    w=>{w.target_cuts[1].observation.actual.public_new_work_package_events--;},
    w=>{w.target_cuts[1].observation.actual.generated_event_bytes++;},
    w=>{w.target_cuts[1].observation.sample_events=1;},
    w=>{w.target_cuts[0].observation.metrics.plan_query.p95_ns=7;},
    w=>{w.target_cuts[0].observation.metrics.review_packet.errors=['incomplete'];},
    w=>{w.target_cuts[1].observation.metrics.operation_exact.output_bytes=[null];},
    w=>{w.target_cuts[1].observation.metrics.work_package_save_readable={};},
    w=>{w.final_cut.last_sequence++;},
    w=>{w.actual.public_event_bytes++;},
  ];
  for(const change of controls) {
    const witness=rfHistoryCutsFixture();change(witness);
    assert.throws(()=>verifyNG003RFHistoryCuts(witness));
  }
});

// Synthetic arithmetic only: these controls cannot create generated history evidence.
function rfCountTransitionFixture() {
  const cut=n=>({generation_id:'count-generation',last_sequence:n,last_digest:`event-${n}`,byte_boundary:100*n});
  const receipt=(n,id)=>({result_root:`result-${n}`,event:{generation_id:'count-generation',sequence:n,
    event_digest:`event-${n}`,operation_id:id}});
  const sources=Array.from({length:17},(_,i)=>({source_id:`source-${i}`,applicability:{kind:'applicable',scenario_ids:['S1']}}));
  const rebase={generation_id:'count-generation',route:'work_package_revise_frozen',previous:{work_package_id:'T-1',revision:2},
    plan_ref:{plan_id:'P',revision:6},candidate:{state:'frozen',revision:3,behavior_contract:{
      sources,scenarios:[{basis:sources.map(row=>({kind:'plan_source',source_id:row.source_id}))}]}},
    evolution:{baseline_approved:null,equivalences:[]},baseline_change:{bindings:{synthetic:true},decision:{synthetic:true}}};
  const dense={generation_id:'count-generation',operation_id:'dense',route:'work_package_review_correct',
    candidate_ref:{work_package_id:'T-1',revision:3},review_strategy:{mode:'full'},passed_obligations:[{synthetic:true}]};
  const original={generation_id:'count-generation',operation_id:'prefix'};
  const metric={status:'measured',samples_ns:[7],p50_ns:7,p95_ns:null,max_ns:7,errors:[],output_bytes:[31]};
  return {before:cut(53),transition:{before:cut(53),after:cut(62),public_mutation_events:9,plan_review_slots:4,
    request:rebase,new_source_count:17},after_record:cut(63),final_cut:cut(64),reserved_events:11,actual_events:11,sample_events:0,
    shape:{current_plan_work_packages:1000,work_package_tracks:1,first_frozen:false,approved_work_package:false,
      lineage:{generation_id:'count-generation',baseline_approved:null,previous_frozen:{reference:{work_package_id:'T-1',revision:2}}},
      lineage_root:'synthetic-lineage',retained_plan_facts:[3,6].map(revision=>({plan_ref:{plan_id:'P',revision},facts_root:'synthetic-facts'})),
      candidate_ref:{work_package_id:'T-1',revision:3},plan_ref:{plan_id:'P',revision:6},packet_obligations:1,
      owner_payload_bytes:{Bootstrap:1,Planning:2,Review:3,WorkPackage:4}},
    dense_request:dense,dense_receipt:receipt(64,'dense'),
    historical_exact:[['prefix',original,receipt(13,'prefix')],['dense',dense,receipt(64,'dense')]].map(([label,request,receipt])=>
      ({label,request,receipt,cut:cut(64),publication:{status:'historical'},four_owner_states_unchanged:true})),
    metrics:Object.fromEntries(['plan_query','work_package_query','preparation_context','review_packet','operation_exact','operation_missing']
      .map(lane=>[lane,structuredClone(metric)])),
    endpoint_wall_ns:7,endpoint_wall_scope:'mutation-read-after-pretty-including-fixture-request-return-journals'};
}

test('count-history transition requires exact public increments, rebuilt sources and historical originals',()=>{
  assert.deepEqual(verifyNG003RFCountTransition(rfCountTransitionFixture(),64,1000),{target:64,transition_events:11,sample_events:0});
  for(const change of [
    t=>{t.actual_events=10;},t=>{t.reserved_events=12;},t=>{t.before.last_sequence++;},
    t=>{t.transition.after.last_sequence--;},t=>{t.after_record.generation_id='other';},t=>{t.final_cut.last_sequence++;},
    t=>{t.shape.first_frozen=true;},t=>{t.shape.approved_work_package=true;},t=>{t.shape.work_package_tracks=2;},
    t=>{delete t.shape.owner_payload_bytes.Review;},t=>{t.shape.retained_plan_facts.shift();},t=>{delete t.shape.lineage;},t=>{t.transition.request.evolution.baseline_approved={revision:1};},
    t=>{delete t.transition.request.baseline_change;},t=>{t.transition.request.candidate.behavior_contract.sources.pop();},
    t=>{t.transition.request.candidate.behavior_contract.scenarios[0].basis[0].source_id='old-source';},
    t=>{t.dense_request.review_strategy.mode='delta';},t=>{t.dense_request.passed_obligations=[];},
    t=>{t.historical_exact.pop();},t=>{t.historical_exact[0].request.generation_id='another-generation';},
    t=>{t.historical_exact[0].publication.status='current';},t=>{t.historical_exact[0].four_owner_states_unchanged=false;},
    t=>{t.sample_events=1;},t=>{t.metrics.plan_query.p95_ns=7;},t=>{delete t.metrics.review_packet;},
    t=>{t.endpoint_wall_scope='mutation_only';},
  ]) {
    const value=rfCountTransitionFixture();change(value);
    assert.throws(()=>verifyNG003RFCountTransition(value,64,1000));
  }
});

test('count history is a separately named closed collect workload',()=>{
  assert.deepEqual(benchmarkOptions(['--suite','ng003','--collect','--workload','rf-count-history']),
    {suite:'ng003',mode:'collect',workload:'rf-count-history'});
  for(const args of [['--workload','rf-count-history'],['--suite','rf','--collect','--workload','rf-count-history'],
    ['--suite','ng003','--collect','--workload','rf-count-history','--events','100000']])
    assert.throws(()=>benchmarkOptions(args));
  const directory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-count-missing-')));
  try {
    assert.throws(()=>verifyNG003RFCountHistory(ng003Result({schema_version:1,kind:'ng003-rf-count-history',
      completed:true,stage:'complete',fatal_error:null,mode:'collect',diagnostic_only:true,
      work_package_acceptance:false,performance_comparison:'not_evaluated'}),'/keelume','digest',directory));
  } finally {rmSync(directory,{recursive:true,force:true});}
});

test('count-history inventory includes each generation original and rejects nested aliases',()=>{
  for(const targets of [[64,96],[10000,100000]]) {
    const directory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-count-originals-')));
    try {
      const expected=[];
      for(const target of targets) {
        const root=join(directory,`rf-count-N${target}`);mkdirSync(root);
        for(const [name,contents] of [['count-transition-requests.jsonl','{"original":true}\\n'],
          ['ng003-rf-count-history-final-readable.json',JSON.stringify({complete:'x'.repeat(1024*1024+17)})]]) {
          const path=join(root,name);writeFileSync(path,contents);expected.push(path);
        }
      }
      const originals=benchmarkRequiredOriginals(directory);
      assert.deepEqual(originals.map(row=>row.path).sort(),expected.sort());
      for(const row of originals){assert.equal(row.digest,fileHash(row.path));assert.equal(row.bytes,readFileSync(row.path).length);}
      symlinkSync(expected[0],join(directory,`rf-count-N${targets[0]}`,'aliased-original.json'));
      assert.throws(()=>benchmarkRequiredOriginals(directory),/resolved flat regular files/);
    } finally {rmSync(directory,{recursive:true,force:true});}
  }
});

// Tiny direct verifier controls only. Target numbers classify one row; these
// files are not a generated history package or real large-cut observations.
function rfHistoryMutationFixture(directory,phase,sequence,readableName=null) {
  const historical=phase.endsWith('_exact_retry');
  const receipt={result_root:`result-${sequence}`,event:{generation_id:'synthetic-generation',
    sequence,event_digest:`event-${sequence}`,operation_id:`operation-${sequence}`}};
  const afterCut=historical?null:{generation_id:receipt.event.generation_id,last_sequence:sequence,
    last_digest:receipt.event.event_digest};
  let original=null;
  if(readableName) {
    const path=join(directory,readableName);
    const raw=Buffer.from(JSON.stringify({mutation:{receipt},read_after:{synthetic:true}}));
    writeFileSync(path,raw);
    original={path,bytes:raw.length,digest:`sha256:${hash(raw)}`,persist_and_digest_wall_ns:1,
      scope:'Synthetic retained readable original for the row verifier only'};
  }
  const row={phase,kind:'public_review_correct',error:null,wall_ns:7,known_outcome_persist_wall_ns:1,
    work:{replay:{full_authority_scans:0}},
    output:{commit:'committed',receipt:structuredClone(receipt),
      ...(historical?{publication:{status:'historical'}}:{})},
    wall_scope:historical?'historical_exact':readableName?'mutation_read_after_pretty':'mutation_only',
    read_after_and_pretty_serialization_included:readableName!==null,
    readable_output_bytes:original?.bytes??null,readable_output_original:original,
    read_after_result:readableName?{result_root:receipt.result_root,operation_id:receipt.event.operation_id}:null};
  return {directory,phase,receipt,afterCut,row};
}

function verifyRFHistoryMutationFixture(fixture) {
  return verifyNG003RFHistoryMutation(fixture.row,fixture.phase,fixture.receipt,fixture.afterCut,fixture.directory);
}

test('RF history sampling follows phase and actual cut, with Exact separately scoped',()=>{
  const directory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-rf-history-rows-')));
  try {
    for(const [phase,sequence,name] of [
      ['equivalence_0',21,'ng003-rf-review-history-first-readable.json'],
      ['H00000_bridge',10000,'ng003-rf-review-history-N10000-readable.json'],
      ['H00001_bridge',100000,'ng003-rf-review-history-N100000-readable.json'],
    ]) {
      const fixture=rfHistoryMutationFixture(directory,phase,sequence,name);
      assert.deepEqual(verifyRFHistoryMutationFixture(fixture),
        {readable_sample:true,wall_scope:'mutation_read_after_pretty'});
      fixture.row.readable_output_original=null;
      assert.throws(()=>verifyRFHistoryMutationFixture(fixture),/sample readable original missing/);
    }
    for(const sequence of [23,9999,10001,99999,100001]) {
      const fixture=rfHistoryMutationFixture(directory,'H00000_bridge',sequence);
      assert.deepEqual(verifyRFHistoryMutationFixture(fixture),
        {readable_sample:false,wall_scope:'mutation_only'});
    }
    for(const sequence of [10000,100000]) {
      for(const phase of ['H00000_generated_exact_retry','review_earliest_exact_retry','review_latest_exact_retry']) {
        const fixture=rfHistoryMutationFixture(directory,phase,sequence);
        assert.deepEqual(verifyRFHistoryMutationFixture(fixture),
          {readable_sample:false,wall_scope:'historical_exact'});
      }
    }
  } finally {rmSync(directory,{recursive:true,force:true});}
});

test('RF history row oracle rejects missing samples, false output claims and replay on any bridge',()=>{
  const directory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-rf-history-row-negatives-')));
  try {
    const sampleControls=[
      f=>{f.row.read_after_and_pretty_serialization_included=false;},
      f=>{delete f.row.read_after_and_pretty_serialization_included;},
      f=>{f.row.readable_output_bytes=null;},
      f=>{f.row.readable_output_bytes=0;},
      f=>{f.row.read_after_result=null;},
      f=>{f.row.read_after_result.result_root='another-root';},
      f=>{f.row.read_after_result.operation_id='another-operation';},
      f=>{f.row.readable_output_original=null;},
      f=>{f.row.readable_output_original.bytes++;},
      f=>{f.row.readable_output_original.digest=`sha256:${'0'.repeat(64)}`;},
      f=>{f.row.readable_output_original.path=join(directory,'ng003-rf-review-history-N100000-readable.json');},
      f=>{f.row.wall_scope='mutation_only';},
      f=>{f.row.work.replay.full_authority_scans=1;},
      f=>{f.row.output.receipt.event.sequence++;},
      f=>{f.afterCut.last_sequence--;},
      f=>{writeFileSync(f.row.readable_output_original.path,'changed original');},
    ];
    for(const change of sampleControls) {
      const fixture=rfHistoryMutationFixture(directory,'H00000_bridge',10000,
        'ng003-rf-review-history-N10000-readable.json');
      change(fixture);
      assert.throws(()=>verifyRFHistoryMutationFixture(fixture));
    }
    const nonsampleControls=[
      f=>{f.row.read_after_and_pretty_serialization_included=true;},
      f=>{delete f.row.read_after_and_pretty_serialization_included;},
      f=>{f.row.readable_output_bytes=31;},
      f=>{delete f.row.readable_output_bytes;},
      f=>{f.row.read_after_result={result_root:f.receipt.result_root,operation_id:f.receipt.event.operation_id};},
      f=>{f.row.readable_output_original={};},
      f=>{f.row.wall_scope='mutation_read_after_pretty';},
      f=>{delete f.row.wall_scope;},
      f=>{f.row.work.replay.full_authority_scans=1;},
      f=>{f.phase='unknown';f.row.phase='unknown';},
    ];
    for(const change of nonsampleControls) {
      const fixture=rfHistoryMutationFixture(directory,'H00000_bridge',9999);
      change(fixture);
      assert.throws(()=>verifyRFHistoryMutationFixture(fixture));
    }
    for(const change of [
      f=>{f.row.output.publication={status:'current'};},
      f=>{f.row.wall_scope='mutation_only';},
      f=>{f.row.read_after_and_pretty_serialization_included=true;},
      f=>{f.afterCut={generation_id:f.receipt.event.generation_id,last_sequence:10000,
        last_digest:f.receipt.event.event_digest};},
    ]) {
      const fixture=rfHistoryMutationFixture(directory,'review_latest_exact_retry',10000);
      change(fixture);
      assert.throws(()=>verifyRFHistoryMutationFixture(fixture));
    }
  } finally {rmSync(directory,{recursive:true,force:true});}
});

test('RF history completion claims without original files cannot qualify',()=>{
  const directory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-rf-history-missing-')));
  try {
    const report={schema_version:1,kind:'ng003-rf-review-history',mode:'collect',completed:true,stage:'complete',fatal_error:null,
      readable_sampling:'first-and-target-cuts-v1',
      timing_contract:'sample-readable-nonsample-mutation-historical-exact-v1',
      diagnostic_only:true,work_package_acceptance:false,performance_comparison:'not_evaluated',
      fixture:{kind:'rf-review-history-t1000-m1-v1',plan_work_packages:1000,retained_tracks:1,target_cuts:[10000,100000],
        history_route:'work_package_review_correct',history_work_package:'T-1',history_slot:'verification_primary',sample_events:0},
      environment:{profile:'release',app_configuration:'test/release',keelume_binary:'/keelume',keelume_binary_digest:'sha256:digest',os:'synthetic',arch:'synthetic'}};
    assert.throws(()=>verifyNG003RFReviewHistory(ng003Result(report),'/keelume','digest',directory));
    for(const key of ['readable_sampling','timing_contract']) {
      const legacy=structuredClone(report);delete legacy[key];
      assert.throws(()=>verifyNG003RFReviewHistory(ng003Result(legacy),'/keelume','digest',directory),
        /readable sampling\/timing contract differs/);
    }
    report.performance_comparison='speedup';
    assert.throws(()=>verifyNG003RFReviewHistory(ng003Result(report),'/keelume','digest',directory),/incomplete\/broadened claims/);
  } finally {rmSync(directory,{recursive:true,force:true});}
});

test('RF history retains three named complete-output originals with incremental hashes',()=>{
  const directory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-rf-history-originals-')));
  try {
    for(const label of ['first','N10000','N100000']) {
      const path=join(directory,`ng003-rf-review-history-${label}-readable.json`);
      writeFileSync(path,JSON.stringify({mutation:{synthetic:true},read_after:{original:'x'.repeat(1024*1024+17)}}));
    }
    const originals=benchmarkRequiredOriginals(directory);
    assert.equal(originals.length,3);
    for(const row of originals) {
      assert.equal(row.digest,fileHash(row.path));
      assert.equal(row.bytes,readFileSync(row.path).length);
    }
  } finally {rmSync(directory,{recursive:true,force:true});}
});

// Synthetic verifier originals only: no actual public fixture or performance evidence.
function rfProbeFixture(rollover=false) {
  const directory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-rf-probe-verifier-'))),copy=structuredClone;
  const work_packages=Array.from({length:1000},(_,i)=>`T-${i+1}`);
  const plan={schema_version:1,id:'P',project_id:'V01',revision:1,state:'draft',goal:'Compile one thousand WorkPackages',
    observable_success:['The active query contains the scale graph'],non_goals:['Do not create WorkPackageSpecs'],
    constraints:['Use a deterministic chain'],assumptions:['The Store is local'],unacceptable_failures:['Do not omit an event'],
    requirements:work_packages.map((owner_work_package_id,i)=>({id:`R-${i+1}`,title:`Deliver scale WorkPackage ${i+1}`,kind:'behavior',owner_work_package_id})),
    milestones:[{id:'M-1',title:'First milestone',outcome:'The WorkPackage is execution ready',exit_conditions:['WorkPackageSpec is approved'],work_package_ids:work_packages}],
    execution_dependencies:work_packages.slice(1).map((downstream_work_package_id,i)=>({upstream_work_package_id:work_packages[i],downstream_work_package_id,intent:'Scale chain'})),
    selected_frontier:['T-1'],sources:[]};
  const source_refs=[{kind:'goal'}];
  for(const section of ['observable_success','non_goals','constraints','assumptions','unacceptable_failures'])
    for(const value of plan[section])source_refs.push({kind:'text',section,text_digest:`sha256:${hash(JSON.stringify(value))}`});
  for(const row of plan.requirements)source_refs.push({kind:'requirement',requirement_id:row.id});
  source_refs.push({kind:'milestone_outcome',milestone_id:'M-1'},
    {kind:'milestone_exit',milestone_id:'M-1',text_digest:`sha256:${hash(JSON.stringify('WorkPackageSpec is approved'))}`});
  for(const row of plan.execution_dependencies)source_refs.push({kind:'dependency',upstream_work_package_id:row.upstream_work_package_id,downstream_work_package_id:row.downstream_work_package_id});
  plan.responsibility_contract={version:1,definitions:[{id:'fixture-delivery',source_refs,owner_work_package_id:'T-1',required_support:{kind:'all_work_packages'}}]};
  const cut=n=>({generation_id:'synthetic-generation',last_sequence:n,last_digest:`event-${n}`,byte_boundary:n*100});
  const shape=()=>({work_package_tracks:1,owner_payload_bytes:{Bootstrap:11,Planning:13,Review:17,WorkPackage:19}});
  const seed=cut(20),pendingCut=cut(28),final=cut(29);
  const anchor=rollover?{sequence:28,event_digest:'event-28',byte_boundary:2800}:null;
  const pointer=rollover?{body:{current:{anchor:copy(anchor)}}}:null;
  const position=(at,indexed,due,base=null,ptr=null)=>({cut:copy(at),
    locator_coverage:{...copy(indexed),source_inputs_digest:'synthetic-source'},current_shape:shape(),
    pointer:copy(ptr),base_anchor:copy(base),used_previous_base:false,rollover_due:due,
    tail_events:at.last_sequence-(base?.sequence??0),tail_bytes:at.byte_boundary-(base?.byte_boundary??0),
    uncovered_bytes:at.byte_boundary-indexed.byte_boundary});
  const receipt=(at,id)=>({event:{generation_id:at.generation_id,sequence:at.last_sequence,event_digest:at.last_digest,operation_id:id},result_root:`result-${id}`});
  const generatedReceipt=receipt(pendingCut,'generated-7'),bridgeReceipt=receipt(final,'bridge');
  const request=(operation_id,previous_result_root)=>({route:'work_package_review_correct',generation_id:seed.generation_id,
    candidate_ref:{work_package_id:'T-1',revision:2},slot:'verification_primary',operation_id,previous_result_root});
  const seedRequest={...request('seed','unused'),route:'work_package_review_record'};
  const before=position(seed,seed,false),pending=position(pendingCut,seed,rollover),after=position(final,final,false,anchor,pointer);
  const w={schema_version:1,kind:'ng003-generated-rf-declaration-probe',completed:true,stage:'complete',fatal_error:null,
    diagnostic_only:true,work_package_acceptance:false,large_generator_ready:false,generated_event_limit:8,chunk_schedule:[8],
    natural_rollover_required:false,rollover_requirement_met:true,normal_rollover_count:Number(rollover),
    distribution:{current_plan_work_packages:1000,retained_work_package_tracks:1,event_route:'work_package_review_correct',old_selected_plans:0,old_draft_tracks:0},
    rf_declaration_shape:{plan_work_packages:1000,requirements:1000,dependency_edges:999,frontier:['T-1'],non_goals:plan.non_goals,
      responsibility_definitions:1,source_refs:source_refs.length,required_support:{kind:'all_work_packages'},only_project_id_mapped:true},
    limitations:['Synthetic verifier data; not product execution.'],all_historical_prefix_reads_observed:false,unobserved_canonical_prefix_bytes:null,
    seed_cut:seed,seed_shape:shape(),setup_ledger_bytes:2000,setup_events_by_action:{synthetic_seed:20},
    fixed_review_invariants:{candidate_ref:{work_package_id:'T-1',revision:2},candidate:{state:'frozen'},reviewer_occupancy:[{}],
      review_slots:[{slot:'verification_primary',open_findings:[]}]},review_seed:{request:seedRequest,receipt:{result_root:'seed-result'}},
    final_cut:final,final_position:after,complete_probe_wall_ns:100,total_fixture_wall_ns:101,
    observations:[],chunks:[{chunk:'A',before,pending,after_bridge:after,generated_events:8,generated_event_bytes:800,
      generated_artifact_bytes:0,generated_work_package_ids:[],generated_single_work_package_id:'T-1',bridge_work_package_id:'T-1',normal_rollover_exercised:rollover,
      generated_original_exact_after_bridge:true,generated_original_exact_scope:'last generated request in this chunk',all_historical_prefix_reads_ruled_out:false}],
    generated_step_costs:Array.from({length:8},(_,index)=>({index,production_preparation_wall_ns:1,event_bytes:100,artifact_bytes:0})),
    setup_operations:['plan_approve','plan_select'].map(operation=>({operation,status:'passed',cause:null})),
    actual:{generated_events:8,generated_event_bytes:800,generated_artifact_bytes:0,public_new_work_package_events:1,public_event_bytes:100,
      public_artifact_bytes:0,public_save_calls_started:0,public_review_calls_started:3,public_exact_retries:2,preview_calls:9,full_owner_comparisons:4}};
  const observe=(phase,kind,extra={})=>w.observations.push({phase,kind,wall_ns:1,...copy(extra)});
  observe('A_generated_write','fixture_raw_write',{generated_events:8,event_bytes:800,artifact_bytes:0,
    per_event_app_transaction:false,crash_guarantee:false,production_preparation_wall_ns:8,original_request_persist_wall_ns:1,raw_write_wall_ns:1});
  for(const edge of ['generated','bridge','exact'])observe(`A_${edge}_owners`,'full_owner_boundary_comparison',
    {owners:4,expected_owner_payload_bytes:60,actual_owner_payload_bytes:60});
  for(const [edge,value] of [['generated',generatedReceipt],['bridge',bridgeReceipt]])
    observe(`A_${edge}_check`,'stored_event_artifact_exact',{receipt:value,event_bytes:100,artifact_bytes:0,
      four_owner_states_compared:true,public_read_after_included:false});
  const readablePath=join(directory,'ng003-rf-declaration-probe-A-bridge-readable.json');
  const readable=JSON.stringify({mutation:{receipt:bridgeReceipt},read_after:{synthetic:true}},null,2);
  writeFileSync(readablePath,readable);
  observe('A_bridge','public_review_correct',{error:null,output:{commit:'committed',receipt:bridgeReceipt},
    readable_output_bytes:Buffer.byteLength(readable),read_after_and_pretty_serialization_included:true,
    read_after_result:{result_root:bridgeReceipt.result_root,operation_id:'bridge'},work:{replay:{full_authority_scans:0}},
    readable_output_original:{path:readablePath,bytes:Buffer.byteLength(readable),digest:'sha256:'+fileHash(readablePath),
      persist_and_digest_wall_ns:1,scope:'Synthetic full readable original binding only.'}});
  for(const [phase,value] of [['A_generated_exact_retry',generatedReceipt],['review_earliest_exact_retry',bridgeReceipt]])
    observe(phase,'public_review_correct',{error:null,output:{commit:'committed',receipt:value,publication:{status:'historical'}}});
  observe('review_earliest_exact_unchanged','historical_exact_without_new_event',
    {receipt:bridgeReceipt,four_owner_states_compared:true,fixed_review_invariants_unchanged:true});
  const setupRows=[['save',{candidate:{work_package_id:'T-1'}}],['freeze',{candidate:{work_package_id:'T-1'}}],['review-record',seedRequest]]
    .map(([action,input])=>({schema_version:1,kind:'fixture-public-request',family:'work_package',action,request_json:JSON.stringify(input)}));
  w.review_setup_request_journal=join(directory,'ng003-generated-rf-declaration-probe-setup.jsonl');
  const setupText=setupRows.map(row=>JSON.stringify(row)).join('\n')+'\n';writeFileSync(w.review_setup_request_journal,setupText);
  w.setup_journal_cost={records:3,bytes:Buffer.byteLength(setupText)};
  const rows=Array.from({length:8},(_,i)=>({schema_version:1,stage:`A_generated_write_${i}`,
    request_json:JSON.stringify(request(`generated-${i}`,i?`result-generated-${i-1}`:'seed-result'))}));
  rows.push({schema_version:1,stage:'A_bridge',request_json:JSON.stringify(request('bridge',generatedReceipt.result_root))},
    {schema_version:1,stage:'A_generated_exact_retry',request_json:rows[7].request_json});
  rows.push({schema_version:1,stage:'review_earliest_exact_retry',request_json:rows[8].request_json});
  w.request_journals=[{path:join(directory,'ng003-generated-rf-declaration-probe-A-requests.jsonl')}];
  w.request_journal={layout:'flat-per-chunk-jsonl',wall_ns:1,retention:'synthetic originals'};
  w.observation_journal=join(directory,'ng003-rf-declaration-probe-observations.jsonl');
  const report={schema_version:1,kind:'ng003-rf-declaration-probe',mode:'collect',completed:true,stage:'complete',fatal_error:null,
    diagnostic_only:true,work_package_acceptance:false,performance_comparison:'not_evaluated',large_generator_ready:false,
    fixture:{kind:'rf-declaration-t1000-m1-v1',plan_work_packages:1000,retained_tracks:1,generated_events:8,public_bridges:1,
      history_route:'work_package_review_correct',history_work_package:'T-1',history_slot:'verification_primary',final_ten_lane_samples:false},
    environment:{profile:'release',app_configuration:'test/release',keelume_binary:'/keelume',keelume_binary_digest:'sha256:digest',os:'synthetic',arch:'synthetic'},
    resource_preflight:{disposition:'attempt-full-output',execution_requested:true,available_memory_bytes:null,peak_memory_bound_bytes:null,
      actual_required_output_bytes:Buffer.byteLength(readable),scope:'Synthetic disposition, not evidence of available memory.',
      counts:{requirements:1000,work_packages:1000,dependency_edges:999,frontier_work_packages:1,responsibility_definitions:1,
        declared_source_refs:source_refs.length,all_work_packages_support_targets:1000,source_ref_support_pairs:source_refs.length*1000}},
    mapping:{project_id:{from:'V01',to:'PROJECT'},work_package_ids:'unchanged',declaration_fields:'current Keelume declaration fields unchanged except project_id',execution:'synthetic NG public flow'},
    limitations:['Synthetic verifier data, never an actual observation.']};
  const fixture={directory,plan,witness:w,report,rows,readablePath};persistRFProbe(fixture);return fixture;
}
function persistRFProbe(f) {
  const {directory,witness:w,report}=f;
  const history=f.rows.map(row=>JSON.stringify(row)).join('\n')+'\n';writeFileSync(w.request_journals[0].path,history);
  Object.assign(w.request_journals[0],{records:f.rows.length,bytes:Buffer.byteLength(history)});
  Object.assign(w.request_journal,{records:f.rows.length,bytes:Buffer.byteLength(history)});
  writeFileSync(w.observation_journal,['observations','chunks'].flatMap(kind=>
    w[kind].map(observation=>JSON.stringify({kind,observation}))).join('\n')+'\n');
  for(const [name,value,key] of [['ng003-rf-declaration-plan.json',f.plan,'declaration_original'],
    ['ng003-generated-rf-declaration-probe.json',w,'witness_original']]) {
    const path=join(directory,name),bytes=JSON.stringify(value);writeFileSync(path,bytes);
    report[key]={path,bytes:Buffer.byteLength(bytes),digest:'sha256:'+fileHash(path)};
  }
  writeFileSync(join(directory,'ng003-rf-declaration-probe-run.json'),JSON.stringify(report));
}
const verifyRFProbe=f=>verifyNG003RFDeclarationProbe(ng003Result(f.report),'/keelume','digest',f.directory);

// Synthetic retained originals for the first-only verifier. Actual retained
// seed/serializer execution belongs to ng003_task4_rf_first_feedback_small.
function rfFirstFeedbackFixture() {
  const base=rfProbeFixture(),directory=base.directory,plan=base.plan,copy=structuredClone;
  const cut=n=>({generation_id:'synthetic-generation',last_sequence:n,last_digest:`event-${n}`,byte_boundary:n*100});
  const shape={work_package_tracks:1,owner_payload_bytes:{Bootstrap:11,Planning:13,Review:17,WorkPackage:19}};
  const position=n=>({cut:cut(n),locator_coverage:{...cut(n),source_inputs_digest:'synthetic-source'},current_shape:copy(shape),
    pointer:null,base_anchor:null,tail_events:n,tail_bytes:n*100,uncovered_bytes:0,rollover_due:false,used_previous_base:false});
  const first=rfHistoryMutationFixture(directory,'equivalence_0',21,'ng003-rf-first-feedback-first-readable.json').row;
  const exact=rfHistoryMutationFixture(directory,'review_earliest_exact_retry',21).row,receipt=first.output.receipt;
  const seedRequest={operation_id:'seed-review',route:'work_package_review_record'},seedReceipt={result_root:'seed-result'};
  const request={protocol:'keelume/1',schema_version:1,project_id:'PROJECT',generation_id:'synthetic-generation',
    route:'work_package_review_correct',candidate_ref:{work_package_id:'T-1',revision:2},slot:'verification_primary',
    operation_id:receipt.event.operation_id,previous_result_root:seedReceipt.result_root,
    passed_obligations:[{obligation_key:'synthetic',obligation_root:'synthetic'}]};
  const original=JSON.stringify(request),rows=['equivalence_0','review_earliest_exact_retry']
    .map(stage=>({schema_version:1,stage,request_json:original}));
  const actual={generated_events:0,generated_event_bytes:0,generated_artifact_bytes:0,public_new_work_package_events:1,
    public_event_bytes:100,public_artifact_bytes:0,public_save_calls_started:0,public_review_calls_started:2,
    public_exact_retries:1,preview_calls:1,full_owner_comparisons:2};
  const w={schema_version:1,kind:'ng003-generated-rf-first-feedback',completed:true,stage:'first_feedback_complete',fatal_error:null,
    diagnostic_only:true,work_package_acceptance:false,large_generator_ready:false,fixture_retained_for_diagnosis:false,
    stop_after:'first_public_correction_and_original_mutation_exact',readable_sampling:'first-only-v1',
    timing_contract:'sample-readable-nonsample-mutation-historical-exact-v1',generated_event_limit:0,chunk_schedule:[],chunk_bounds:null,
    history_targets:[],target_cuts:[],chunks:[],sample_events:0,natural_rollover_required:false,rollover_requirement_met:true,
    normal_rollover_count:0,all_historical_prefix_reads_observed:false,unobserved_canonical_prefix_bytes:null,
    distribution:{current_plan_work_packages:1000,retained_work_package_tracks:1,event_route:'work_package_review_correct',old_selected_plans:0,old_draft_tracks:0},
    rf_declaration_shape:{plan_work_packages:1000,requirements:1000,dependency_edges:999,frontier:['T-1'],non_goals:copy(plan.non_goals),
      responsibility_definitions:1,source_refs:plan.responsibility_contract.definitions[0].source_refs.length,
      required_support:{kind:'all_work_packages'},only_project_id_mapped:true},
    seed_cut:cut(20),seed_shape:copy(shape),final_cut:cut(21),final_position:position(21),actual,
    public_seed_setup_wall_ns:3,public_seed_setup_timing_scope:'retained-plan-wire-consumers-no-decision-pretty-v1',
    plan_seed_same_cut_consumer_actions:null,
    setup_operations:['plan_approve','plan_select'].map((operation,index)=>({operation,status:'passed',cause:null,
      started_ns:index,finished_ns:index+1,duration_ns:1,output_bytes:null,
      output_bytes_scope:'unmeasured-no-decision-pretty-v1',
      timing_scope:'retained-plan-call-and-journals-no-pretty-v1',consumer_oracle_included:false})),
    first_correction:{stage:'first_legal_public_correction_complete',cut:cut(21),position:position(21),event_bytes:100,
      request_bytes:Buffer.byteLength(original),readable_output_bytes:first.readable_output_bytes,wall_ns:first.wall_ns},
    review_seed:{request:seedRequest,receipt:seedReceipt},fixture_root:join(directory,'synthetic-fixture'),
    setup_ledger_bytes:2000,setup_events_by_action:{synthetic:20},
    fixed_review_invariants:{candidate_ref:{work_package_id:'T-1',revision:2},candidate:{state:'frozen'},reviewer_occupancy:[{}],
      review_slots:[{slot:'verification_primary',open_findings:[]}]},
    limitations:['Synthetic verifier controls only; not a public operation or performance observation.'],
    observations:[first,
      {phase:'equivalence_0_cold',kind:'fresh_app_acquisition',wall_ns:1,error:null},
      {phase:'equivalence_0_owners',kind:'full_owner_boundary_comparison',wall_ns:1,owners:4,expected_owner_payload_bytes:60,actual_owner_payload_bytes:60},
      {phase:'equivalence_0_check',kind:'stored_event_artifact_exact',wall_ns:1,receipt:copy(receipt),event_bytes:100,artifact_bytes:0,
        four_owner_states_compared:true,public_read_after_included:false},
      {phase:'equivalence_0_position',before:position(20),after:position(21)},exact,
      {phase:'review_earliest_exact_cold',kind:'fresh_app_acquisition',wall_ns:1,error:null},
      {phase:'review_earliest_exact_unchanged',kind:'historical_exact_without_new_event',wall_ns:1,
        receipt:copy(receipt),four_owner_states_compared:true,fixed_review_invariants_unchanged:true}],
    observation_journal:join(directory,'ng003-rf-first-feedback-observations.jsonl'),
    public_outcome_journal:join(directory,'ng003-rf-first-feedback-public-outcomes.jsonl'),
    seed_request_journal:join(directory,'fixture-seed-requests.jsonl'),seed_outcome_journal:join(directory,'fixture-seed-outcomes.jsonl'),
    seed_locator:join(directory,'fixture-seed-root.json'),request_journal:{layout:'flat-per-chunk-jsonl'},
    request_journals:[{path:join(directory,'ng003-generated-rf-first-feedback-first-requests.jsonl')}]};
  const mapped=copy(plan);mapped.project_id='PROJECT';
  const frozen={...copy(mapped),revision:2,state:'frozen'},approved={...copy(mapped),revision:3,state:'approved'};
  const preparation={protocol:'keelume/1',schema_version:1,generation_id:w.seed_cut.generation_id,project_id:'PROJECT',work_package_id:'T0000'};
  const planSelector=revision=>({protocol:'keelume/1',schema_version:1,generation_id:w.seed_cut.generation_id,
    project_id:'PROJECT',candidate_ref:{plan_id:'P',revision}});
  const setup=[['bootstrap','initialize',{operation_id:'init'}],['plan','SavePlan',{candidate:mapped}],
    ['plan','Freeze',{route:'plan_freeze',candidate:frozen}],['work_package','preparation-context',preparation],
    ['plan','ReviewPacket',planSelector(2)],
    ...Array.from({length:4},()=>[['plan','SubmissionPrepare',{}],['plan','ReviewRecord',{}]]).flat(),
    ['plan','Readiness',{}],['plan','ApprovalPrepare',{}],['plan','ApprovalPrepare',{}],
    ['plan','Approve',{route:'plan_approve',candidate:approved,frozen_ref:{plan_id:'P',revision:2}}],
    ['work_package','preparation-context',preparation],['plan','SelectionPrepare',planSelector(3)],
    ['plan','SelectionPrepare',{}],['plan','Select',{route:'plan_select',selected_plan:{plan_id:'P',revision:3}}],
    ['work_package','preparation-context',{...preparation,work_package_id:'T-1'}],['work_package','save',{}],['work_package','freeze',{}],
    ['work_package','review-packet',{}],['work_package','submission-prepare',{}],['work_package','review-record',seedRequest],
    ['work_package','review-packet',{}],['work_package','submission-prepare',{}]]
    .map(([family,action,input])=>({schema_version:1,kind:'fixture-public-request',family,action,request_json:JSON.stringify(input)}));
  const outcomes=setup.map(row=>({schema_version:1,kind:'fixture-public-return',family:row.family,action:row.action,
    operation_id:null,commit:null,publication:null,
    request_bytes:Buffer.byteLength(row.request_json),output_bytes:null,public_call_wall_ns:1,error:null,
    receipt:row.action==='review-record'?seedReceipt:null}));
  for(const index of [3,17])outcomes[index].error='AppError { source: Engine, code: "unknown_selection", object: Null, detail: "no current selected Plan occurrence", stage: None, operation: None, cause: None, write_observation: None, committed: None, original: Some(PlanningError { code: UnknownSelection, detail: "no current selected Plan occurrence" }) }';
  Object.assign(outcomes[2],{commit:'committed',receipt:{route:'plan_freeze',candidate_ref:{plan_id:'P',revision:2}}});
  Object.assign(outcomes[16],{commit:'committed',receipt:{route:'plan_approve',target:{plan_id:'P',revision:3},selection_occurrence_root:null}});
  const returns=rows.map((row,index)=>({schema_version:1,phase:row.stage,request_digest:`sha256:${hash(row.request_json)}`,
    public_call_wall_ns:1,output:copy([first,exact][index].output),error:null}));
  const report={schema_version:1,kind:'ng003-rf-first-feedback',mode:'collect',completed:true,stage:'first_feedback_complete',fatal_error:null,
    diagnostic_only:true,work_package_acceptance:false,performance_comparison:'not_evaluated',readable_sampling:'first-only-v1',
    timing_contract:'sample-readable-nonsample-mutation-historical-exact-v1',
    fixture:{kind:'rf-first-feedback-t1000-m1-v1',plan_work_packages:1000,retained_tracks:1,generated_events:0,public_corrections:1,
      mutation_exact_retries:1,history_route:'work_package_review_correct',history_work_package:'T-1',history_slot:'verification_primary',sample_events:0},
    environment:copy(base.report.environment),limitations:copy(w.limitations)};
  const fixture={directory,plan,witness:w,report,rows,setup,outcomes,returns};persistRFFirstFeedback(fixture);return fixture;
}

function persistRFFirstFeedback(f) {
  const {directory,witness:w,report}=f;
  const retain=(name,value)=>{
    const path=join(directory,name),raw=JSON.stringify(value);writeFileSync(path,raw);
    return {path,bytes:Buffer.byteLength(raw),digest:`sha256:${fileHash(path)}`};
  };
  const journal=(path,rows)=>{
    const raw=rows.map(row=>JSON.stringify(row)).join('\n')+'\n';writeFileSync(path,raw);return Buffer.byteLength(raw);
  };
  const requestBytes=journal(w.request_journals[0].path,f.rows);
  for(const target of [w.request_journal,w.request_journals[0]])Object.assign(target,{records:f.rows.length,bytes:requestBytes});
  journal(w.observation_journal,w.observations.map(observation=>({kind:'observations',observation})));
  journal(w.public_outcome_journal,f.returns);
  const setupBytes=journal(w.seed_request_journal,f.setup),outcomeBytes=journal(w.seed_outcome_journal,f.outcomes);
  w.setup_journal_cost={records:f.setup.length,bytes:setupBytes};
  retain('fixture-seed-root.json',{fixture_root:w.fixture_root,requests:w.seed_request_journal,outcomes:w.seed_outcome_journal});
  w.seed_feedback=retain('ng003-rf-first-feedback-seed.json',{stage:'public_seed_complete',cut:w.seed_cut,shape:w.seed_shape,
    ledger_bytes:w.seed_cut.byte_boundary,wall_ns:1,complete_readable_bytes:null,request_journal_bytes:setupBytes,outcome_journal_bytes:outcomeBytes});
  w.first_feedback=retain('ng003-rf-first-feedback-first.json',w.first_correction);
  report.declaration_original=retain('ng003-rf-first-feedback-declaration.json',f.plan);
  report.witness_original=retain('ng003-generated-rf-first-feedback.json',w);
  retain('ng003-rf-first-feedback-run.json',report);
}
const verifyRFFirstFeedback=f=>verifyNG003RFFirstFeedback(ng003Result(f.report),'/keelume','digest',f.directory);

test('RF first feedback is closed collect-only with no numeric or history continuation knobs',()=>{
  assert.deepEqual(benchmarkOptions(['--suite','ng003','--collect','--workload','rf-first-feedback']),
    {suite:'ng003',mode:'collect',workload:'rf-first-feedback'});
  for(const args of [['--workload','rf-first-feedback'],['--suite','ng003','--workload','rf-first-feedback'],
    ['--suite','rf','--collect','--workload','rf-first-feedback'],
    ['--suite','ng003','--collect','--workload','rf-first-feedback','--events','1'],
    ['--suite','ng003','--collect','--workload','rf-first-feedback','--work_packages','4']])assert.throws(()=>benchmarkOptions(args));
});

test('RF first feedback binds retained seed, first readable original, mutation Exact and final accounting',()=>{
  const f=rfFirstFeedbackFixture();
  try {
    assert.equal(f.setup.length,29);
    assert.deepEqual(f.outcomes.flatMap((row,index)=>row.error===null?[]:[index]),[3,17]);
    const checked=verifyRFFirstFeedback(f);
    assert.equal(checked.observations_complete,true);
    assert.equal(checked.measurements_complete,false);
    assert.equal(checked.work_package_acceptance,false);
    const retained=benchmarkRequiredOriginals(f.directory).find(row=>row.path.endsWith('/ng003-rf-first-feedback-first-readable.json'));
    assert.equal(retained.digest,fileHash(retained.path));
    assert.equal(retained.bytes,readFileSync(retained.path).length);
    assert.throws(()=>verifyNG003RFReviewHistory(ng003Result(f.report),'/keelume','digest',f.directory));
    const mixed=ng003Result(f.report);mixed.stdout+='\n'+JSON.stringify({schema_version:1,kind:'ng003-rf-review-history'})+'\n';
    assert.throws(()=>verifyNG003RFFirstFeedback(mixed,'/keelume','digest',f.directory),/mixed\/missing report/);
    assert.throws(()=>verifyNG003RFFirstFeedback(ng003Result(f.report),'/keelume','old-source-digest',f.directory),/environment\/binary differs/);
  } finally {rmSync(f.directory,{recursive:true,force:true});}
});

test('RF first feedback rejects bad shared retained seed, missing Exact, changed originals and broadened claims',()=>{
  const controls=[
    f=>{f.witness.observations=f.witness.observations.filter(row=>row.phase!=='review_earliest_exact_retry');},
    f=>{f.witness.observations.find(row=>row.phase==='review_earliest_exact_unchanged').fixed_review_invariants_unchanged=false;},
    f=>{f.witness.observations.find(row=>row.phase==='review_earliest_exact_cold').error='failed';},
    f=>{f.witness.observations.find(row=>row.phase==='equivalence_0_owners').actual_owner_payload_bytes++;},
    f=>{f.witness.observations.find(row=>row.phase==='equivalence_0').read_after_result.result_root='wrong';},
    f=>{f.witness.observations.find(row=>row.phase==='review_earliest_exact_retry').output.publication={status:'current'};},
    f=>{f.rows[1].request_json+=' ';},
    f=>{f.returns.pop();},
    f=>{f.outcomes.pop();},
    f=>{f.witness.setup_operations[0].output_bytes=0;},
    f=>{delete f.witness.setup_operations[0].output_bytes;},
    f=>{delete f.witness.setup_operations[0].output_bytes_scope;},
    f=>{f.witness.setup_operations[0].timing_scope='expanded-plan-call-and-pretty-v1';},
    f=>{f.witness.setup_operations[0].consumer_oracle_included=true;},
    f=>{f.witness.setup_operations[0].duration_ns++;},
    f=>{f.witness.setup_operations.pop();},
    f=>{f.witness.setup_operations.push({...f.witness.setup_operations[0]});},
    f=>{delete f.witness.public_seed_setup_timing_scope;},
    f=>{f.witness.plan_seed_same_cut_consumer_actions=['SavePlan'];},
    f=>{delete f.witness.plan_seed_same_cut_consumer_actions;},
    f=>{[f.setup[5],f.setup[6]]=[f.setup[6],f.setup[5]];
      [f.outcomes[5],f.outcomes[6]]=[f.outcomes[6],f.outcomes[5]];},
    f=>{f.outcomes[3].error=null;},
    f=>{f.outcomes[17].error=f.outcomes[17].error.replace('unknown_selection','unknown_work_package');},
    f=>{f.setup[3].action='save';f.outcomes[3].action='save';},
    f=>{f.outcomes[17].receipt={unexpected:'effect'};},
    f=>{f.outcomes[3].operation_id='unexpected-operation';},
    f=>{f.outcomes[16].commit=null;},
    f=>{f.outcomes[22].error=f.outcomes[3].error;},
    f=>{f.outcomes[21].error=f.outcomes[3].error;},
    f=>{
      const input=JSON.parse(f.setup[17].request_json);input.work_package_id='T-1';
      f.setup[17].request_json=JSON.stringify(input);f.outcomes[17].request_bytes=Buffer.byteLength(f.setup[17].request_json);
    },
    f=>{
      const input=JSON.parse(f.setup[18].request_json);input.candidate_ref.revision=2;
      f.setup[18].request_json=JSON.stringify(input);f.outcomes[18].request_bytes=Buffer.byteLength(f.setup[18].request_json);
    },
    f=>{f.witness.actual.generated_events=1;},
    f=>{f.witness.final_cut.last_sequence++;},
    f=>{f.witness.final_position.locator_coverage.byte_boundary--;},
    f=>{f.witness.chunks=[{chunk:'H00000'}];},
    f=>{f.witness.target_cuts=[{observation:{cut:{last_sequence:10000}}}];},
    f=>{f.report.stage='complete';},
    f=>{f.report.performance_comparison='speedup';},
    f=>{f.report.fixture.plan_work_packages=4;},
    f=>{f.plan.execution_dependencies.pop();},
  ];
  for(const change of controls) {
    const f=rfFirstFeedbackFixture();
    try {change(f);persistRFFirstFeedback(f);assert.throws(()=>verifyRFFirstFeedback(f));}
    finally {rmSync(f.directory,{recursive:true,force:true});}
  }
  for(const corrupt of [
    f=>{writeFileSync(join(f.directory,'ng003-rf-first-feedback-first-readable.json'),'{}');},
    f=>{rmSync(join(f.directory,'ng003-rf-first-feedback-first-readable.json'));},
    f=>{writeFileSync(join(f.directory,'ng003-generated-rf-first-feedback.json'),'{}');},
  ]) {
    const f=rfFirstFeedbackFixture();
    try {corrupt(f);assert.throws(()=>verifyRFFirstFeedback(f));}
    finally {rmSync(f.directory,{recursive:true,force:true});}
  }
});

test('RF declaration probe is closed collect-only and does not change existing defaults',()=>{
  assert.deepEqual(benchmarkOptions(['--suite','ng003','--collect','--workload','rf-declaration-probe']),
    {suite:'ng003',mode:'collect',workload:'rf-declaration-probe'});
  assert.deepEqual(benchmarkOptions([]),{suite:'ng003',mode:'strict'});
  assert.deepEqual(benchmarkOptions(['--suite','ng003','--collect']),{suite:'ng003',mode:'collect'});
  assert.deepEqual(benchmarkOptions(['--suite','ng003','--collect','--workload','review-scale']),
    {suite:'ng003',mode:'collect',workload:'review-scale'});
  for(const args of [['--workload','rf-declaration-probe'],['--suite','ng003','--workload','rf-declaration-probe'],
    ['--suite','rf','--collect','--workload','rf-declaration-probe'],
    ['--suite','ng003','--collect','--workload','100k'],
    ['--suite','ng003','--collect','--workload','rf-declaration-probe','--workload','rf-declaration-probe']])
    assert.throws(()=>benchmarkOptions(args));
});

test('RF probe accepts complete synthetic short-window originals with optional natural rollover, never performance PASS',()=>{
  for(const due of [false,true]) {
    const f=rfProbeFixture(due);
    try {
      const result=verifyRFProbe(f);
      assert.equal(result.observations_complete,true);assert.equal(result.measurements_complete,false);
      assert.equal(result.work_package_acceptance,false);assert.equal(result.performance_comparison,'not_evaluated');
      // Cross a hash chunk boundary without requiring a giant in-memory fixture.
      const bytes=JSON.stringify({mutation:{synthetic:true},read_after:{synthetic:'x'.repeat(2*1024*1024)}});
      writeFileSync(f.readablePath,bytes);
      const row=f.witness.observations.find(row=>row.phase==='A_bridge');
      row.readable_output_bytes=Buffer.byteLength(bytes);row.readable_output_original.bytes=Buffer.byteLength(bytes);
      row.readable_output_original.digest='sha256:'+fileHash(f.readablePath);
      f.report.resource_preflight.actual_required_output_bytes=Buffer.byteLength(bytes);persistRFProbe(f);
      assert.equal(verifyRFProbe(f).observations_complete,true);
      const original=benchmarkRequiredOriginals(f.directory).find(row=>row.path===f.readablePath);
      assert.deepEqual(original,{path:f.readablePath,bytes:Buffer.byteLength(bytes),digest:fileHash(f.readablePath)});
    } finally {rmSync(f.directory,{recursive:true,force:true});}
  }
});

test('RF probe rejects changed RF shape, false completion, broadened workload and broken public/Exact boundaries',()=>{
  const changes=[
    f=>{f.report.completed=false;f.report.stage='resource_preflight';},
    f=>{f.report.resource_preflight.disposition=null;f.report.resource_preflight.execution_requested=false;},
    f=>{f.report.environment.keelume_binary='/other';},
    f=>{f.report.schema_version=2;},
    f=>{f.plan.execution_dependencies.pop();},
    f=>{f.plan.selected_frontier.push('T-2');},
    f=>{f.plan.responsibility_contract.definitions[0].required_support={kind:'none'};},
    f=>{f.plan.responsibility_contract.definitions[0].source_refs.pop();},
    f=>{f.witness.distribution.retained_work_package_tracks=1000;},
    f=>{f.witness.generated_event_limit=100000;},
    f=>{f.witness.metrics={};},
    f=>{f.witness.final_cut={...f.witness.final_cut,last_sequence:30};},
    f=>{f.witness.chunks[0].pending.locator_coverage.byte_boundary++;},
    f=>{f.witness.chunks[0].normal_rollover_exercised=true;},
    f=>{f.witness.observations.find(row=>row.phase==='A_bridge').read_after_result.result_root='wrong';},
    f=>{f.witness.observations.find(row=>row.phase==='A_bridge_owners').actual_owner_payload_bytes++;},
    f=>{f.witness.observations.find(row=>row.phase==='A_generated_exact_retry').output.publication={status:'current'};},
    f=>{f.rows[10].request_json=f.rows[9].request_json;},
    f=>{f.witness.actual.public_exact_retries=1;}
  ];
  for(const change of changes) {
    const f=rfProbeFixture();
    try {change(f);persistRFProbe(f);assert.throws(()=>verifyRFProbe(f));}
    finally {rmSync(f.directory,{recursive:true,force:true});}
  }
});

test('RF probe binds retained full output and small originals without parsing the full output',()=>{
  const changes=[
    f=>{writeFileSync(f.readablePath,'changed');},
    f=>{rmSync(f.readablePath);},
    f=>{const target=join(f.directory,'substituted.json');writeFileSync(target,'{}');rmSync(f.readablePath);symlinkSync(target,f.readablePath);},
    f=>{writeFileSync(f.report.witness_original.path,'{}');},
    f=>{writeFileSync(f.witness.observation_journal,'{}\n');},
    f=>{writeFileSync(f.witness.request_journals[0].path,'{}\n');},
    f=>{writeFileSync(join(f.directory,'ng003-rf-declaration-probe-run.json'),'{}');}
  ];
  for(const change of changes) {
    const f=rfProbeFixture();
    try {change(f);assert.throws(()=>verifyRFProbe(f));}
    finally {rmSync(f.directory,{recursive:true,force:true});}
  }
  const f=rfProbeFixture();
  try {
    f.witness.observations.find(row=>row.phase==='A_bridge').readable_output_original.bytes++;
    persistRFProbe(f);assert.throws(()=>verifyRFProbe(f));
  } finally {rmSync(f.directory,{recursive:true,force:true});}
});

test('RF probe rejects wrong selection and mixed RF, NG and review-scale reports in both directions',()=>{
  const f=rfProbeFixture(),review=reviewScaleFixture();
  try {
    const ng=ng003Fixture('collect'),rf=benchmarkFixture('collect'),base=ng003Result(f.report);
    for(const changed of [{...base,status:1},ng003Result(f.report,benchmarkName),
      {...base,stdout:base.stdout.replace('1 passed','0 passed')},
      ...[f.report,ng,review.report,rf].map(other=>({...base,stdout:base.stdout+'\n'+JSON.stringify(other)}))])
      assert.throws(()=>verifyNG003RFDeclarationProbe(changed,'/keelume','digest',f.directory));
    const mixed=value=>({...value,stdout:value.stdout+'\n'+JSON.stringify(f.report)});
    assert.throws(()=>verifyNG003Benchmark(mixed(ng003Result(ng)),'/keelume','digest','collect'));
    assert.throws(()=>verifyNG003ReviewScale(mixed(ng003Result(review.report)),'/keelume','digest',review.directory));
    assert.throws(()=>verifyReleaseBenchmark(mixed(ng003Result(rf,benchmarkName)),
      '/fixture','/keelume','digest','collect',rawDirectory));
  } finally {rmSync(f.directory,{recursive:true,force:true});rmSync(review.directory,{recursive:true,force:true});}
});

test('benchmark runtime selects the actual release libtest and binds its bytes',()=>{
  const external=realpathSync(mkdtempSync(join(tmpdir(),'keelume-benchmark-artifact-')));
  try {
    const directory=join(external,PIN.host,'release/deps');mkdirSync(directory,{recursive:true});
    const executable=join(directory,'keelume_app-0123456789abcdef');writeFileSync(executable,'synthetic artifact');
    const artifact={reason:'compiler-artifact',manifest_path:join(ROOT,'crates/keelume-app/Cargo.toml'),
      target:{name:'keelume_app',kind:['lib'],src_path:join(ROOT,'crates/keelume-app/src/lib.rs')},
      profile:{test:true,debug_assertions:false,opt_level:'3'},executable};
    const result=rows=>({status:0,signal:null,stdout:rows.map(x=>JSON.stringify(x)).join('\n')});
    const finished={reason:'build-finished',success:true};
    assert.equal(selectBenchmarkExecutable(result([artifact,finished]),external).digest,fileHash(executable));
    assert.throws(()=>selectBenchmarkExecutable({...result([artifact,finished]),capture_complete:false,error:'controlled raw capture failure'},external));
    assert.equal(selectBenchmarkExecutable({...result([artifact,finished]),capture_complete:true,diagnostic_complete:false,diagnostic_error:'EPIPE'},external).digest,fileHash(executable));
    for(const rows of [[finished],[artifact,artifact,finished],[artifact,{...finished,success:false}],
      [{...artifact,target:{...artifact.target,kind:['bin']}},finished],
      [{...artifact,profile:{...artifact.profile,test:false}},finished],
      [{...artifact,profile:{...artifact.profile,debug_assertions:true}},finished],
      [{...artifact,manifest_path:'/other/Cargo.toml'},finished],
      [{...artifact,executable:join(external,'keelume_app-0123456789abcdef')},finished]])
      assert.throws(()=>selectBenchmarkExecutable(result(rows),external));
    assert.throws(()=>selectBenchmarkExecutable({...result([artifact,finished]),status:1},external));
  } finally {rmSync(external,{recursive:true,force:true});}
});

test('benchmark Darwin RSS uses byte units and refuses absent, duplicate or invalid values',()=>{
  const output='0.01 real 0.00 user 0.00 sys\n  2097152  maximum resident set size\n';
  assert.equal(benchmarkRuntimeMemory(output).maximum_rss_bytes,2097152);
  for(const text of ['',output+output,output.replace('2097152','0'),output.replace('2097152','-1'),
    output.replace('2097152','1.5'),output.replace('2097152','999999999999999999')])
    assert.throws(()=>benchmarkRuntimeMemory(text));
});

const benchmarkName='compile::v01_benchmark::v01_benchmark';
const ng003Name='compile::v01_benchmark::ng003_benchmark';

test('benchmark selects the supported public operation suite and refuses the historical RF producer',()=>{
  assert.deepEqual(benchmarkOptions([]),{suite:'ng003',mode:'strict'});
  assert.deepEqual(benchmarkOptions(['--collect','--suite','ng003']),{suite:'ng003',mode:'collect'});
  for(const args of [['--suite'],['--suite','other'],['--collect','--collect'],
    ['--suite','rf','--suite','ng003'],['ng003'],['--unknown']])
    assert.throws(()=>benchmarkOptions(args));
  const rules=JSON.parse(readFileSync(join(ROOT,'architecture/rules.json'),'utf8'));
  const command=releaseBenchmarkCommand(rules);
  assert.deepEqual(command,releaseBenchmarkCommand(rules,'ng003'));
  assert.equal(command[command.indexOf('--')-1],ng003Name);
  assert.deepEqual(command.slice(command.indexOf('--')),['--','--exact','--show-output','--test-threads=1']);
  assert.throws(()=>benchmarkOptions(['--suite','rf']),/supported benchmark suite/);
  assert.throws(()=>releaseBenchmarkCommand(rules,'rf'),/supported benchmark suite/);
  assert.throws(()=>releaseBenchmarkCommand(rules,'other'));
});

// Synthetic verifier inputs are not measurements or evidence for the product.
function ng003Fixture(mode='strict') {
  const count=mode==='strict'?20:3;
  const lanes=['plan_query','work_package_query','preparation_context','review_packet','work_package_save_readable',
    'work_package_save_exact','review_record_readable','review_correct_readable','operation_exact','operation_missing'];
  const work=()=>Object.fromEntries(['source_acquisitions','replayed_events','root_calculations',
    'canonical_bytes','git_starts','written_bytes','fsyncs'].map(key=>[key,null]));
  return {schema_version:1,kind:'ng003-public-operation-benchmark',mode,
    fixture:{kind:'ng003-public-owners-v1'},environment:{profile:'release',app_configuration:'test/release',
      keelume_binary:'/keelume',keelume_binary_digest:'sha256:digest',setup:'synthetic verifier only',cold_definition:'synthetic'},
    scales:['small','medium','large'].map((scale_id,index)=>({scale_id,initial_events:(index+1)*100,
      work_packages:index+1,ledger_bytes:(index+1)*1000,setup_ns:30,fixture_valid:true,gaps:[],
      owner_state_bytes:{bootstrap:2,planning:3,review:5,work_package:null},
      setup_operations:['plan_approve','plan_select','work_package_approve'].map((operation,i)=>({operation,
        started_ns:i*10,finished_ns:(i+1)*10,duration_ns:10,status:'passed',output_bytes:null})),
      limitations:['Synthetic verifier input; all work counters unknown; no product measurement or RF comparison.'],
      metrics:Object.fromEntries(lanes.map(lane=>[lane,{status:'measured',samples_ns:Array(count).fill(1),
        p50_ns:1,p95_ns:mode==='strict'?1:null,max_ns:1,errors:[],output_bytes:Array(count).fill(null),work:work()}]))}))};
}
function ng003Result(report,name=ng003Name) {
  return {status:0,signal:null,stdout:`running 1 test\ntest ${name} ... ok\n${JSON.stringify(report)}\n`+
    'test result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 149 filtered out; finished in 1.00s\n'};
}
test('NG003 verifier separates complete measurements, missing work and acceptance',()=>{
  const report=ng003Fixture();
  const lane=report.scales[0].metrics.work_package_save_readable;
  lane.samples_ns[19]=9_000_000_000;lane.max_ns=9_000_000_000;
  const observed=verifyNG003Benchmark(ng003Result(report),'/keelume','digest');
  assert.equal(observed.measurements_complete,true);
  assert.equal(observed.work_package_acceptance,false);
  assert.equal(observed.performance_comparison,'not_evaluated');
  assert(observed.unknown_work.includes('small/plan_query/fsyncs'));
  assert(observed.unknown_work.includes('small/owner_state_bytes/work_package'));
  report.scales[0].metrics.review_packet.errors=[{index:1,cause:'actual operation refused'}];
  report.scales[1].metrics.operation_exact={status:'unavailable',reason:'fixture failed before original commit'};
  assert.equal(verifyNG003Benchmark(ng003Result(report),'/keelume','digest').measurements_complete,false);
  const failedSetup=ng003Fixture();
  Object.assign(failedSetup.scales[0].setup_operations[0],{status:'failed',cause:'public approval refused'});
  assert.equal(verifyNG003Benchmark(ng003Result(failedSetup),'/keelume','digest').measurements_complete,false);
  const collected=verifyNG003Benchmark(ng003Result(ng003Fixture('collect')),'/keelume','digest','collect');
  assert.equal(collected.measurements_complete,false);
  assert.equal(collected.diagnostic_only,true);
});
test('NG003 verifier rejects zero selection, wrong suite and fabricated summaries',()=>{
  for(const mutate of [
    r=>{r.schema_version=2;},r=>{r.kind='rf';},r=>{r.fixture.kind='legacy';},
    r=>{r.environment.keelume_binary_digest='sha256:other';},r=>{r.environment.profile='debug';},
    r=>{r.scales.pop();},r=>{r.scales[1].initial_events=r.scales[0].initial_events;},
    r=>{r.scales[0].fixture_valid=false;},r=>{r.scales[0].limitations=[];},
    r=>{delete r.scales[0].owner_state_bytes;},r=>{delete r.scales[0].owner_state_bytes.work_package;},
    r=>{r.scales[0].owner_state_bytes.work_package=0;},r=>{r.scales[0].owner_state_bytes.work_package=-1;},
    r=>{r.scales[0].owner_state_bytes.attempt=1;},
    r=>{delete r.scales[0].setup_operations;},r=>{r.scales[0].setup_operations=[];},
    r=>{r.scales[0].setup_operations.splice(0,1);},
    r=>{r.scales[0].setup_operations[0].operation='private_helper';},
    r=>{r.scales[0].setup_operations[0].duration_ns=1;},
    r=>{r.scales[0].setup_operations[1].started_ns=9;r.scales[0].setup_operations[1].duration_ns=11;},
    r=>{r.scales[0].setup_operations.at(-1).finished_ns=31;r.scales[0].setup_operations.at(-1).duration_ns=11;},
    r=>{r.scales[0].setup_operations[0].status='skipped';},
    r=>{r.scales[0].setup_operations[0].status='failed';},
    r=>{delete r.scales[0].setup_operations[0].output_bytes;},
    r=>{delete r.scales[0].metrics.work_package_save_exact;},
    r=>{delete r.scales[0].metrics.operation_exact;},
    r=>{delete r.scales[0].metrics.operation_missing;},
    r=>{r.scales[0].metrics.plan_query.samples_ns=[];},
    r=>{r.scales[0].metrics.plan_query.p95_ns=0;},
    r=>{delete r.scales[0].metrics.plan_query.work.fsyncs;},
    r=>{r.scales[0].metrics.plan_query.work.fsyncs=[];},
    r=>{r.scales[0].metrics.plan_query.errors=[{index:20,cause:'bad index'}];},
  ]) {const report=ng003Fixture();mutate(report);
    assert.throws(()=>verifyNG003Benchmark(ng003Result(report),'/keelume','digest'));}
  const report=ng003Fixture();
  assert.throws(()=>verifyNG003Benchmark(ng003Result(report,benchmarkName),'/keelume','digest'));
  assert.throws(()=>verifyNG003Benchmark({...ng003Result(report),status:1},'/keelume','digest'));
  assert.throws(()=>verifyNG003Benchmark({...ng003Result(report),stdout:'test result: ok. 0 passed; 0 failed; 0 ignored'},'/keelume','digest'));
  const repeated=ng003Result(report);repeated.stdout+=JSON.stringify(report)+'\n';
  assert.throws(()=>verifyNG003Benchmark(repeated,'/keelume','digest'));
});

test('review-scale is an explicit bounded collect selector, never strict or 100k',()=>{
  assert.deepEqual(benchmarkOptions(['--suite','ng003','--collect','--workload','review-scale']),
    {suite:'ng003',mode:'collect',workload:'review-scale'});
  for(const args of [
    ['--workload','review-scale'],['--suite','ng003','--workload','review-scale'],
    ['--suite','rf','--collect','--workload','review-scale'],
    ['--suite','ng003','--collect','--workload'],
    ['--suite','ng003','--collect','--workload','100k'],
    ['--suite','ng003','--collect','--workload','public-history'],
    ['--suite','ng003','--collect','--workload','review-scale','--workload','review-scale'],
  ])assert.throws(()=>benchmarkOptions(args));
});

// Arithmetic-consistent verifier inputs only. No public transaction, product
// measurement, normal-rollover execution or acceptance evidence is manufactured.
function reviewScaleFixture(skipB=false) {
  const directory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-review-scale-verifier-')));
  const copy=structuredClone,owners={Bootstrap:11,Planning:13,Review:17,WorkPackage:19};
  const shape=()=>({work_package_tracks:4,owner_payload_bytes:{...owners}});
  const point=(sequence,bytes)=>({generation_id:'synthetic-generation',last_sequence:sequence,
    last_digest:'synthetic-event-'+sequence,byte_boundary:bytes});
  const receipt=(at,id)=>({event:{generation_id:at.generation_id,sequence:at.last_sequence,
    event_digest:at.last_digest,operation_id:id},result_root:'synthetic-result-'+id});
  const w={schema_version:1,kind:'ng003-generated-review-scale',completed:true,stage:'complete',fatal_error:null,
    diagnostic_only:true,work_package_acceptance:false,large_generator_ready:false,generated_event_limit:544,
    chunk_schedule:[32,480,32],natural_rollover_required:true,rollover_requirement_met:true,
    distribution:{current_plan_work_packages:4,retained_work_package_tracks:4,event_route:'work_package_review_correct',
      old_selected_plans:0,old_draft_tracks:0},seed_cut:point(20,2000),seed_shape:shape(),
    setup_events_by_action:{synthetic_seed:20},setup_ledger_bytes:2000,
    public_seed_setup_wall_ns:100,review_seed:{wall_ns:100},public_template_preparation_wall_ns:100,
    complete_setup_wall_ns:10000,total_fixture_wall_ns:20000,
    setup_operations:['plan_approve','plan_select'].map((operation,index)=>({operation,status:'passed',
      started_ns:index*10,finished_ns:(index+1)*10,duration_ns:10,output_bytes:1})),
    observations:[],chunks:[],request_journals:[],sample_lanes:[],sample_events:9,
    metrics:copy(ng003Fixture('collect').scales[0].metrics),
    limitations:['Synthetic verifier inputs only; no product observation, performance or acceptance claim.']};
  const report={schema_version:2,kind:'ng003-review-scale-benchmark',mode:'collect',
    fixture:{kind:'ng003-review-scale-v1',plan_work_packages:4,retained_tracks:4,
      chunk_schedule:[32,480,32],skippable_chunk:'B',generated_event_limit:544},
    environment:{...ng003Fixture('collect').environment,readable_boundary:'synthetic only',
      comparability:'synthetic only',os:'synthetic',arch:'synthetic'},witness:w,fatal_error:null,
    diagnostic_only:true,work_package_acceptance:false,performance_comparison:'not_evaluated'};
  const fixture={directory,report,journals:[]};
  const writeLines=(path,rows)=>{
    const value=rows.map(row=>JSON.stringify(row)).join('\n')+'\n';
    writeFileSync(path,value);return Buffer.byteLength(value);
  };
  const seedOriginal=JSON.stringify({route:'work_package_save_draft',generation_id:w.seed_cut.generation_id,
    operation_id:'synthetic-seed-save',candidate:{work_package_id:'T0003',state:'draft'}});
  const setupRows=[{schema_version:1,kind:'fixture-public-request',family:'work_package',action:'save',request_json:seedOriginal}];
  w.review_setup_request_journal=join(directory,'ng003-generated-review-scale-setup.jsonl');
  const setupBytes=writeLines(w.review_setup_request_journal,setupRows);
  w.setup_operations.push({operation:'setup_request_journal',started_ns:20,finished_ns:21,duration_ns:1,
    journal_bytes:setupBytes,request_bytes:Buffer.byteLength(seedOriginal)});
  w.setup_journal_cost={records:1,bytes:setupBytes,wall_ns:1,scope:'synthetic synced-journal accounting'};
  const addJournal=(name,rows)=>{
    const path=join(directory,`ng003-generated-review-scale-${name}-requests.jsonl`);
    w.request_journals.push({path,records:rows.length,bytes:writeLines(path,rows)});
    fixture.journals.push(rows);
  };
  const record=(stage,request_json)=>({schema_version:1,stage,request_json});
  const observe=(phase,kind,extra={})=>w.observations.push({phase,kind,wall_ns:1,...copy(extra)});
  const exact=(phase,value)=>observe(phase,'public_review_correct',
    {error:null,output:{commit:'committed',receipt:value,publication:{status:'historical'}}});
  const position=(at,indexed,due,anchor,pointer)=>({cut:copy(at),locator_coverage:{...copy(indexed),
    source_inputs_digest:'synthetic-source'},current_shape:shape(),pointer:copy(pointer),base_anchor:copy(anchor),
    used_previous_base:false,tail_events:at.last_sequence-(anchor?.sequence??0),
    tail_bytes:at.byte_boundary-(anchor?.byte_boundary??0),uncovered_bytes:at.byte_boundary-indexed.byte_boundary,
    rollover_due:due});
  const bridges=new Map();
  let at=copy(w.seed_cut),anchor=null,pointer=null,generated=0,rollovers=0,previousResult='synthetic-seed-result';
  for(const name of skipB?['A','C']:['A','B','C']) {
    const count=name==='B'?480:32,due=skipB?name==='A':name==='B';
    const before=position(at,at,false,anchor,pointer);
    const pendingCut=point(at.last_sequence+count,at.byte_boundary+count*100);
    const pending=position(pendingCut,at,due,anchor,pointer);
    const rows=[];
    const request=id=>JSON.stringify({route:'work_package_review_correct',generation_id:at.generation_id,
      candidate_ref:{work_package_id:'T0000',revision:2},slot:'verification_primary',operation_id:id,
      previous_result_root:previousResult});
    for(let i=0;i<count;i++) {
      const id=`synthetic-${name}-${i}`,original=request(id);
      rows.push(record(`${name}_generated_write_${i}`,original));
      previousResult='synthetic-result-'+id;
    }
    const generatedReceipt=receipt(pendingCut,`synthetic-${name}-${count-1}`);
    const bridgeId=`synthetic-${name}-bridge`,bridgeOriginal=request(bridgeId);
    const afterCut=point(pendingCut.last_sequence+1,pendingCut.byte_boundary+100);
    const bridgeReceipt=receipt(afterCut,bridgeId);
    rows.push(record(name+'_bridge',bridgeOriginal),record(name+'_generated_exact_retry',rows[count-1].request_json));
    bridges.set(name,{original:bridgeOriginal,receipt:bridgeReceipt});
    previousResult=bridgeReceipt.result_root;
    if(due) {
      anchor={sequence:pendingCut.last_sequence,event_digest:pendingCut.last_digest,byte_boundary:pendingCut.byte_boundary};
      pointer={body:{current:{anchor:copy(anchor)}}};rollovers++;
    }
    const after=position(afterCut,afterCut,false,anchor,pointer);
    w.chunks.push({chunk:name,before,pending,after_bridge:after,generated_events:count,
      generated_event_bytes:count*100,generated_artifact_bytes:0,generated_work_package_ids:[],
      generated_single_work_package_id:'T0000',bridge_work_package_id:'T0000',normal_rollover_exercised:due,
      generated_original_exact_after_bridge:true,generated_original_exact_scope:'last generated request in this chunk',
      all_historical_prefix_reads_ruled_out:false});
    observe(name+'_generated_write','fixture_raw_write',{generated_events:count,event_bytes:count*100,
      artifact_bytes:0,per_event_app_transaction:false,crash_guarantee:false,
      production_preparation_wall_ns:1,original_request_persist_wall_ns:1,raw_write_wall_ns:1});
    for(const edge of ['generated','bridge','exact'])observe(`${name}_${edge}_owners`,'full_owner_boundary_comparison',
      {owners:4,expected_owner_payload_bytes:60,actual_owner_payload_bytes:60});
    for(const [edge,value] of [['generated',generatedReceipt],['bridge',bridgeReceipt]])
      observe(`${name}_${edge}_check`,'stored_event_artifact_exact_and_read_after',
        {receipt:value,event_bytes:100,artifact_bytes:0,four_owner_states_compared:true});
    observe(name+'_bridge','public_review_correct',{error:null,output:{commit:'committed',receipt:bridgeReceipt},
      readable_output_bytes:1,read_after_and_pretty_serialization_included:true,work:{replay:{full_authority_scans:0}}});
    exact(name+'_generated_exact_retry',generatedReceipt);
    if(name==='C')for(const [edge,source] of [['earliest','A'],['latest','C']]) {
      const value=bridges.get(source);
      rows.push(record(`review_${edge}_exact_retry`,value.original));
      exact(`review_${edge}_exact_retry`,value.receipt);
      observe(`review_${edge}_exact_unchanged`,'historical_exact_without_new_event',
        {receipt:value.receipt,four_owner_states_compared:true,fixed_review_invariants_unchanged:true});
    }
    addJournal(name,rows);generated+=count;at=afterCut;
  }
  const k=w.chunks.length;
  w.normal_rollover_count=rollovers;w.final_cut=copy(at);w.sample_cut=copy(at);
  w.final_position=copy(w.chunks.at(-1).after_bridge);
  w.actual={generated_events:generated,generated_event_bytes:generated*100,generated_artifact_bytes:0,
    public_new_work_package_events:k,public_event_bytes:k*100,public_artifact_bytes:0,public_save_calls_started:0,
    public_review_calls_started:2*k+2,public_exact_retries:k+2,preview_calls:generated+k,
    full_owner_comparisons:3*k+2,production_preparation_wall_ns:1};
  const samples=[];
  for(const lane of Object.keys(w.metrics)) {
    w.metrics[lane].output_bytes=[1,1,1];
    for(let index=0;index<3;index++) {
      const original=['work_package_save_exact','operation_exact'].includes(lane)?seedOriginal:
        JSON.stringify(['review_record_readable','review_correct_readable'].includes(lane)?
          {slot:'decomposition_primary',candidate_ref:{work_package_id:`T000${index}`}}:{synthetic_lane:lane,index});
      samples.push(record('sample_'+lane,original));
    }
    const new_events=['work_package_save_readable','review_record_readable','review_correct_readable'].includes(lane)?3:0;
    const after=point(at.last_sequence+new_events,at.byte_boundary+new_events*100);
    w.sample_lanes.push({lane,before:copy(at),after:copy(after),new_events});at=after;
  }
  w.post_sample_cut=copy(at);addJournal('samples',samples);
  w.request_journal={layout:'flat-per-chunk-jsonl',records:w.request_journals.reduce((n,row)=>n+row.records,0),
    bytes:w.request_journals.reduce((n,row)=>n+row.bytes,0),wall_ns:1,retention:'synthetic originals'};
  w.observation_journal=join(directory,'ng003-review-scale-observations.jsonl');
  persistReviewScale(fixture);return fixture;
}
function persistReviewScale(fixture) {
  const w=fixture.report.witness;
  writeFileSync(join(fixture.directory,'ng003-generated-review-scale.json'),JSON.stringify(w));
  writeFileSync(join(fixture.directory,'ng003-review-scale-observations.jsonl'),
    ['observations','chunks'].flatMap(kind=>w[kind].map(observation=>JSON.stringify({kind,observation}))).join('\n')+'\n');
}
function rewriteReviewJournal(fixture,index,rows) {
  const w=fixture.report.witness,value=rows.map(row=>JSON.stringify(row)).join('\n')+'\n';
  const metadata=w.request_journals[index];writeFileSync(metadata.path,value);
  metadata.records=rows.length;metadata.bytes=Buffer.byteLength(value);fixture.journals[index]=rows;
  w.request_journal.records=w.request_journals.reduce((n,row)=>n+row.records,0);
  w.request_journal.bytes=w.request_journals.reduce((n,row)=>n+row.bytes,0);
}
const verifyReviewScale=fixture=>verifyNG003ReviewScale(ng003Result(fixture.report),'/keelume','digest',fixture.directory);
test('review-scale accepts only complete ABC or naturally shortened AC observations, never performance PASS',()=>{
  for(const skipB of [false,true]) {
    const fixture=reviewScaleFixture(skipB);
    try {
      const observed=verifyReviewScale(fixture);
      assert.equal(observed.observations_complete,true);assert.equal(observed.measurements_complete,false);
      assert.equal(observed.diagnostic_only,true);assert.equal(observed.work_package_acceptance,false);
      assert.equal(observed.performance_comparison,'not_evaluated');
      assert(observed.unknown_work.includes('plan_query/fsyncs'));
      assert.equal(observed.report.witness.actual.generated_events,skipB?64:544);
    } finally {rmSync(fixture.directory,{recursive:true,force:true});}
  }
});
test('review-scale rejects changed bounds, cuts, rollover, owner/Exact/readable evidence and final samples',()=>{
  const mutate=[
    f=>{f.report.schema_version=1;},f=>{f.report.kind='other';},f=>{f.report.mode='strict';},
    f=>{f.report.environment.keelume_binary_digest='sha256:other';},f=>{f.report.environment.profile='debug';},
    f=>{f.report.fixture.generated_event_limit=100000;},f=>{f.report.work_package_acceptance=true;},
    f=>{f.report.witness.completed=false;},f=>{f.report.witness.distribution.retained_work_package_tracks=3;},
    f=>{f.report.witness.chunks[1].chunk='C';},f=>{f.report.witness.chunks[0].generated_events=33;},
    f=>{f.report.witness.chunks[1].normal_rollover_exercised=false;},
    f=>{f.report.witness.chunks[1].after_bridge.base_anchor.sequence--;},
    f=>{f.report.witness.chunks[0].pending.locator_coverage.last_sequence++;},
    f=>{f.report.witness.chunks[0].pending.uncovered_bytes++;},
    f=>{f.report.witness.normal_rollover_count=0;},
    f=>{f.report.witness.observations=f.report.witness.observations.filter(row=>row.phase!=='A_generated_owners');},
    f=>{f.report.witness.observations.find(row=>row.phase==='A_bridge').read_after_and_pretty_serialization_included=false;},
    f=>{f.report.witness.observations.find(row=>row.phase==='A_bridge').work.replay.full_authority_scans=1;},
    f=>{f.report.witness.observations.find(row=>row.phase==='A_generated_exact_retry').output.receipt.result_root='wrong';},
    f=>{f.report.witness.observations.find(row=>row.phase==='review_earliest_exact_unchanged').fixed_review_invariants_unchanged=false;},
    f=>{f.report.witness.actual.public_new_work_package_events++;},f=>{f.report.witness.sample_cut.last_sequence++;},
    f=>{f.report.witness.sample_events=0;},f=>{f.report.witness.post_sample_cut.byte_boundary++;},
    f=>{f.report.witness.sample_lanes[0].new_events=1;},f=>{delete f.report.witness.metrics.operation_missing;},
    f=>{f.report.witness.metrics.plan_query.samples_ns.pop();},f=>{f.report.witness.metrics.plan_query.p95_ns=1;},
    f=>{f.report.witness.metrics.plan_query.errors=[{index:0,cause:'failed'}];},
    f=>{f.report.witness.metrics.plan_query.work.fsyncs=[];},f=>{f.report.witness.limitations=[];},
    f=>{f.report.witness.setup_operations[0].status='failed';},f=>{f.report.witness.setup_journal_cost.bytes++;},
  ];
  for(const change of mutate) {
    const fixture=reviewScaleFixture();
    try {
      change(fixture);persistReviewScale(fixture);
      assert.throws(()=>verifyReviewScale(fixture));
    } finally {rmSync(fixture.directory,{recursive:true,force:true});}
  }
});
test('review-scale retains byte-exact originals and rejects missing, truncated, escaped and substituted raw files',()=>{
  const cases=[
    f=>{rmSync(f.report.witness.request_journals[0].path);},
    f=>{const path=f.report.witness.request_journals[0].path;writeFileSync(path,readFileSync(path).subarray(0,-1));},
    f=>{f.report.witness.request_journals[0].path=join(f.directory,'..','outside.jsonl');persistReviewScale(f);},
    f=>{const path=f.report.witness.request_journals[0].path,target=join(f.directory,'substitute.jsonl');
      writeFileSync(target,readFileSync(path));rmSync(path);symlinkSync(target,path);},
    f=>{writeFileSync(join(f.directory,'ng003-generated-review-scale.json'),'{}');},
    f=>{const path=f.report.witness.observation_journal;writeFileSync(path,readFileSync(path).subarray(0,-1));},
    f=>{const rows=structuredClone(f.journals[0]),input=JSON.parse(rows.at(-1).request_json);
      input.previous_result_root='different original';rows.at(-1).request_json=JSON.stringify(input);
      rewriteReviewJournal(f,0,rows);persistReviewScale(f);},
    f=>{const index=f.journals.length-1,rows=structuredClone(f.journals[index]);
      rows[15].request_json+=' ';rewriteReviewJournal(f,index,rows);persistReviewScale(f);},
  ];
  for(const change of cases) {
    const fixture=reviewScaleFixture();
    try {change(fixture);assert.throws(()=>verifyReviewScale(fixture));}
    finally {rmSync(fixture.directory,{recursive:true,force:true});}
  }
});
test('review-scale rejects zero/wrong tests, duplicate reports and mixed legacy reports in either direction',()=>{
  const fixture=reviewScaleFixture();
  try {
    const old=ng003Fixture('collect'),result=ng003Result(fixture.report);
    for(const changed of [{...result,status:1},ng003Result(fixture.report,benchmarkName),
      {...result,stdout:result.stdout.replace('1 passed;','0 passed;')},
      {...result,stdout:result.stdout+JSON.stringify(fixture.report)+'\n'},
      {...result,stdout:result.stdout+JSON.stringify(old)+'\n'},
      {...result,stdout:result.stdout+JSON.stringify({schema_version:2,fixture:{},scales:[]})+'\n'}])
      assert.throws(()=>verifyNG003ReviewScale(changed,'/keelume','digest',fixture.directory));
    assert.throws(()=>verifyNG003Benchmark({...ng003Result(old),
      stdout:ng003Result(old).stdout+JSON.stringify(fixture.report)+'\n'},'/keelume','digest','collect'));
  } finally {rmSync(fixture.directory,{recursive:true,force:true});}
});

// Test-owned synthetic raw files exercise the verifier, never product evidence.
const rawDirectory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-benchmark-raw-')));
after(()=>rmSync(rawDirectory,{recursive:true,force:true}));
const syntheticTrace=[
  {event:'start',sid:'synthetic'},
  {event:'cmd_name',sid:'synthetic',name:'ls-tree'},
  {event:'exit',sid:'synthetic',t_abs:0.001},
].map(row=>JSON.stringify(row)).join('\n')+'\n';
function rawEvidenceFixture(directory,trace=syntheticTrace,stdout='{"ok":true}\n') {
  return Object.fromEntries(Object.entries({trace,stdout,stderr:''}).map(([key,content])=>{
    const path=join(directory,key);writeFileSync(path,content);
    return [key,{path,digest:'sha256:'+fileHash(path),
      ...(key==='trace'?{bytes:Buffer.byteLength(content)}:{})}];
  }));
}
const syntheticRaw=rawEvidenceFixture(rawDirectory);
function benchmarkCostFixture(mode) {
  const phases=()=>({full_acquisitions:0,fallbacks:[],phase_ns:[]});
  const producerStats=()=>Object.fromEntries(['store_replays','ledger_events_seen','evidence_records_seen',
    'git_paths_resolved','git_blobs_hashed','input_bytes_hashed','reuse_candidates_seen',
    'reuse_field_comparisons','plan_steps_emitted','prerequisite_edges_emitted',
    'semantic_witness_root_visits','work_units'].map(key=>[key,0]));
  const snapshot=()=>({
    store_io:{completed_reads:1,completed_range_reads:0,completed_read_bytes:100,failed_reads:0,
      write_chunks:1,written_bytes:100,runtime_write_chunks:1,runtime_written_bytes:80},
    artifact_decode:{attempts:1,input_bytes:100},
    history:{summary_scans:0,checked_bucket_reads:1,checked_bucket_bytes:100,decoded_rows:1,
      decoded_locator_rows:0,generation_source_checks:1,current_summary_bucket_reads:1,
      current_summary_bucket_bytes:100,canonical_range_reads:0,canonical_range_bytes:0},
    replay:{cache_candidate_decodes:1,authority_stamp_set_observations:1,ledger_raw_hashes:0,
      full_authority_scans:0,event_decodes:0},
    current_restore_calls:['planning','work_package_spec','attempt.raw','finding'].map(owner=>({
      boundary:owner+'.prepare',input_rows:1,payload_bytes:100,changed_owner_delta_bytes:null,
      elapsed_ns:1,completed:true})),
  });
  const rows=count=>Array.from({length:count},(_,index)=>({index,expected_root_query_ns:1,
    mutation_cli_ns:1,mutation_application_ns:1,refresh_ns:1,read_query_ns:1,error:null,
    store_work:snapshot(),refresh_store_work:snapshot(),refresh_and_read_store_work:snapshot(),refresh_phases:phases()}));
  const checkpoint=()=>({mutation_application_ns:1,refresh_ns:1,
    mutation_entry:'public_application',scope:'synthetic App crossing, not CLI',setup_read_diagnostics:phases(),
    mutation_store_work:snapshot(),refresh_store_work:snapshot()});
  return {scope:'synthetic App only',current_restore_scope:'inclusive synthetic prepare',
    replay_scope:'Store full scanner only',root_summary_scope:'inclusive successful prepare only',
    application_open_store_work:snapshot(),application_open_phases:phases(),warm_active_query_aggregate:snapshot(),
    work_package_mutation_phases:rows(mode==='collect'?3:20),external_append_phases:rows(mode==='collect'?3:20),
    application_mutation_diagnostic:{diagnostic_only:true,source:'synthetic same-source App',phase_output:'raw',samples:rows(3)},
    work_package_application_costs:{diagnostic_only:true,scope:'synthetic same-source App',phase_output:'raw',samples:rows(3)},
    checkpoint_events:checkpoint(),checkpoint_bytes:checkpoint(),
    evidence_reads:{diagnostic_only:true,p95_ns:null,scope:'synthetic cost report, not actual product evidence',
      unmeasured:['heap'],setup_ns:1,full_audit_ns:1,rebuild_ns:1,
      inventory:{records:24,entries:1536,unique_commits:1,unique_commit_paths:64,unique_blobs:8,referenced_bytes:100,events:100100},
      samples:['evidence_current','verification_plan','release_snapshot','release_current','mixed_open','mixed_getters',
        'same_cut_refresh','append_refresh','cache_fallback'].flatMap(lane=>Array.from({length:3},(_,index)=>({
          lane,index,wall_ns:1,error:null,git_starts:1,git_commands:{'ls-tree':1},git_internal_seconds_sum:0.001,
          ...structuredClone(syntheticRaw),
          ...(lane==='mixed_getters'?{}:{
            evidence_producer_stats:producerStats(),query_producer_stats:producerStats()}),
          store_work:snapshot(),phases:phases(),external_append_ns:1})))}};
}
function benchmarkFixture(mode='strict') {
  const metric=count=>({status:'measured',samples_ns:Array(count).fill(1),errors:[],p50_ns:1,
    p95_ns:mode==='strict'?1:null,max_ns:1});
  return {schema_version:2,mode,fixture:{path:'/fixture',work_packages:1000,events:100000},
    environment:{profile:'release',app_configuration:'test/release',keelume_binary:'/keelume',keelume_binary_digest:'sha256:digest'},
    scales:[10000,100000].map(events=>({events,fixture_valid:true,active_attempt:true,gaps:[],
      timing:{setup_ns:1,full_audit_ns:1,initial_recovery_ns:1,application_open_ns:1,runtime_publication_ns:1,
        checkpoint_events_setup_ns:1,checkpoint_bytes_setup_ns:1,total_ns:1,
        external_append_samples_ns:Array(mode==='collect'?3:20).fill(1)},
      cost_limitations:['synthetic measurements only'],work:benchmarkCostFixture(mode),metrics:{
      ...Object.fromEntries([['fresh_cli_active',20],['warm_active_query',50],['external_append_refresh',20],
        ['compiled_hook',1000],['durable_mutation_readable',20],['checkpoint_events',1],['checkpoint_bytes',1]]
        .map(([name,count])=>[name,{...metric(mode==='collect'&&!name.startsWith('checkpoint_')?3:count),
          ...(name.startsWith('checkpoint_')?{boundary:{
            before:{sequence:events+1023,checkpoint_sequence:events+(name==='checkpoint_events'?0:1022),
              journal_events:name==='checkpoint_events'?1023:1,journal_bytes:name==='checkpoint_events'?1000000:4194303},
            after:{sequence:events+1024,checkpoint_sequence:events+1024,journal_events:0,journal_bytes:0}
          }}:{})} ])),
      capsule_bytes:100}}))};
}
function verifyBenchmarkFixture(report,mode=report.mode) {
  const result={status:0,signal:null,stdout:`running 1 test\ntest ${benchmarkName} ... ok\n`+
    JSON.stringify(report)+'\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 149 filtered out; finished in 1.00s\n'};
  return verifyReleaseBenchmark(result,'/fixture','/keelume','digest',mode,rawDirectory);
}
test('benchmark strict recomputes p95 and retains slow complete samples without numeric gates',()=>{
  const report=benchmarkFixture();
  const metric=report.scales[0].metrics.fresh_cli_active;
  metric.samples_ns[19]=900000000;metric.max_ns=900000000;
  assert.equal(verifyBenchmarkFixture(report).accepted,true); // p95 != max
  metric.samples_ns[18]=900000000;metric.p95_ns=900000000;
  for(const scale of report.scales) {
    scale.metrics.capsule_bytes=65_536;
    for(const name of ['warm_active_query','external_append_refresh','compiled_hook',
      'durable_mutation_readable','checkpoint_events','checkpoint_bytes']) {
      const lane=scale.metrics[name];
      lane.samples_ns.fill(9_000_000_000);
      lane.p50_ns=lane.p95_ns=lane.max_ns=9_000_000_000;
    }
  }
  const complete=verifyBenchmarkFixture(report);
  assert.equal(complete.accepted,true);
  assert.deepEqual(complete.report,report);
  assert.deepEqual(complete.failures,[]);
});
test('benchmark collect keeps failures and unavailable lanes but never accepts them',()=>{
  const report=benchmarkFixture('collect');
  report.scales[0].metrics.fresh_cli_active.errors=[{index:1,cause:'public operation refused'}];
  report.scales[1].metrics.checkpoint_bytes={status:'unavailable',reason:'boundary not exercised'};
  const result=verifyBenchmarkFixture(report);
  assert.equal(result.accepted,false);assert.equal(result.diagnostic_only,true);
  assert.equal(result.failures.length,2);
  assert.throws(()=>verifyBenchmarkFixture(report,'strict'));
  const partial=benchmarkFixture('collect');
  partial.scales[0].failure={kind:'operation',stage:'runtime_publication',cause:'stdout: committed receipt; stderr: failure'};
  partial.scales[0].metrics.compiled_hook={status:'unavailable',reason:'runtime_publication failed'};
  const preserved=verifyBenchmarkFixture(partial);
  assert.equal(preserved.accepted,false);
  assert.deepEqual(preserved.report.scales[0].metrics.fresh_cli_active.samples_ns,[1,1,1]);
  assert(preserved.failures.some(f=>f.includes('committed receipt')));
  const strict=benchmarkFixture();
  strict.scales[0].failure=partial.scales[0].failure;
  assert.equal(verifyBenchmarkFixture(strict).accepted,false);
  const incomplete=benchmarkFixture();
  incomplete.scales[0].metrics.capsule_bytes=null;
  incomplete.scales[1].gaps=['per-operation memory not measured'];
  incomplete.scales[0].metrics.fresh_cli_active.errors=[{index:0,cause:'public operation failed'}];
  const rejected=verifyBenchmarkFixture(incomplete);
  assert.equal(rejected.accepted,false);
  assert.equal(rejected.failures.length,3);
  const checkpointFailure=benchmarkFixture('collect');
  checkpointFailure.scales[0].metrics.checkpoint_events.errors=[{index:0,cause:'committed; rollover publication failed'}];
  checkpointFailure.scales[0].metrics.checkpoint_events.boundary.after=null;
  const retained=verifyBenchmarkFixture(checkpointFailure);
  assert.equal(retained.accepted,false);
  assert.equal(retained.report.scales[0].metrics.checkpoint_events.errors.length,1);
});
test('benchmark rejects missing/zero samples, forged summaries and mismatched bindings',()=>{
  for(const mutate of [
    r=>{delete r.scales[0].metrics.fresh_cli_active;},
    r=>{r.scales[0].metrics.fresh_cli_active.samples_ns=[];},
    r=>{r.scales[0].metrics.fresh_cli_active.p95_ns=0;},
    r=>{r.scales[0].metrics.capsule_bytes=0;},
    r=>{r.scales[0].metrics.capsule_bytes=1.5;},
    r=>{r.environment.keelume_binary_digest='sha256:other';},
    r=>{r.environment.profile='debug';},r=>{r.fixture.work_packages=1;},
    r=>{r.scales.pop();},r=>{r.scales[0].fixture_valid=false;},
    r=>{r.fatal_error={cause:'invalid fixture'};},
    r=>{r.scales[0].failure={kind:'invalid_fixture',stage:'setup',cause:'invalid fixture'};},
    r=>{delete r.scales[0].metrics.checkpoint_events.boundary;},
    r=>{r.scales[0].metrics.checkpoint_events.boundary.before.journal_events=10;},
    r=>{r.scales[0].metrics.checkpoint_bytes.boundary.before.journal_bytes=1024;},
    r=>{r.scales[0].metrics.checkpoint_bytes.boundary.after.journal_events=1;},
  ]) {const report=benchmarkFixture();mutate(report);assert.throws(()=>verifyBenchmarkFixture(report));}
});

test('Evidence supplement cannot hide missing public lanes or claim measured p95',()=>{
  for(const mutate of [
    r=>{delete r.scales[0].work.evidence_reads;},
    r=>{r.scales[0].work.evidence_reads.samples=[];},
    r=>{r.scales[0].work.evidence_reads.samples[0].error='public read failed';},
  ]) {const r=benchmarkFixture();mutate(r);assert.equal(verifyBenchmarkFixture(r).accepted,false);}
  for(const mutate of [
    r=>{r.scales[0].work.evidence_reads.p95_ns=1;},
    r=>{r.scales[0].work.evidence_reads.inventory.entries=64;},
    r=>{r.scales[0].work.evidence_reads.samples[0].git_starts=0;},
    r=>{r.scales[0].work.evidence_reads.samples[0].trace.digest='invented';},
  ]) {const r=benchmarkFixture();mutate(r);assert.throws(()=>verifyBenchmarkFixture(r));}
});

test('Evidence App producer costs distinguish absent observations from invalid counts',()=>{
  for(const key of ['evidence_producer_stats','query_producer_stats']) {
    for(const remove of [row=>{delete row[key];},row=>{delete row[key].git_blobs_hashed;}]) {
      for(const mode of ['strict','collect']) {
        const report=benchmarkFixture(mode);
        remove(report.scales[0].work.evidence_reads.samples.find(row=>row.lane==='mixed_open'));
        const result=verifyBenchmarkFixture(report);
        assert.equal(result.accepted,false);
        assert(result.failures.some(reason=>reason.includes(key)));
        assert.deepEqual(result.report,report);
      }
    }
    for(const invalid of [-1,'1']) {
      const report=benchmarkFixture();
      report.scales[0].work.evidence_reads.samples.find(row=>row.lane==='same_cut_refresh')[key].work_units=invalid;
      assert.throws(()=>verifyBenchmarkFixture(report),/invalid producer cost/);
    }
  }
  // The successful synthetic fixture observes zero; getters intentionally have no producer stats.
  assert.equal(verifyBenchmarkFixture(benchmarkFixture()).accepted,true);
});

test('Evidence raw files bind trace completeness, summaries and public outcomes inside the run',()=>{
  for(const mutate of [
    row=>{row.trace.path=join(rawDirectory,'absent');},
    row=>{row.stderr.digest='sha256:'+'0'.repeat(64);},
    row=>{row.trace.bytes++;},row=>{row.git_starts++;},
    row=>{row.git_commands={};},row=>{row.git_internal_seconds_sum++;},
  ]) {
    const report=benchmarkFixture();mutate(report.scales[0].work.evidence_reads.samples[0]);
    assert.throws(()=>verifyBenchmarkFixture(report));
  }
  for(const [trace,stdout] of [
    [syntheticTrace.split('\n').slice(0,2).join('\n')+'\n','{"ok":true}\n'], // valid JSONL but missing exit
    [syntheticTrace.slice(0,-1),'{"ok":true}\n'],
    [syntheticTrace,'{"ok":false}\n'],
  ]) {
    const directory=mkdtempSync(join(rawDirectory,'invalid-'));
    const report=benchmarkFixture();
    Object.assign(report.scales[0].work.evidence_reads.samples[0],rawEvidenceFixture(directory,trace,stdout));
    assert.throws(()=>verifyBenchmarkFixture(report));
  }
  const outside=realpathSync(mkdtempSync(join(tmpdir(),'keelume-benchmark-outside-')));
  try {
    const files=rawEvidenceFixture(outside);
    const link=join(rawDirectory,'outside-link');symlinkSync(files.trace.path,link);
    for(const path of [files.trace.path,link]) {
      const report=benchmarkFixture();
      report.scales[0].work.evidence_reads.samples[0].trace={...files.trace,path};
      assert.throws(()=>verifyBenchmarkFixture(report),/outside run directory/);
    }
  } finally {rmSync(outside,{recursive:true,force:true});}
});

test('benchmark costs require actual observations, retain gaps and reject malformed values',()=>{
  for(const mutate of [
    r=>{delete r.scales[0].work;},
    r=>{delete r.scales[0].timing;delete r.scales[0].work.application_open_phases;
      for(const lane of ['work_package_mutation_phases','external_append_phases'])
        r.scales[0].work[lane].forEach(row=>delete row.refresh_phases);},
    r=>{delete r.scales[0].cost_limitations;delete r.scales[0].work.replay_scope;
      delete r.scales[0].work.root_summary_scope;delete r.scales[0].work.checkpoint_events.mutation_entry;
      delete r.scales[0].work.checkpoint_events.scope;},
    r=>{delete r.scales[0].work.work_package_application_costs;},
    r=>{r.scales[0].work.application_mutation_diagnostic.samples=[];},
    r=>{delete r.scales[0].work.checkpoint_bytes.mutation_store_work;},
    r=>{delete r.scales[0].work.application_open_store_work.replay;},
    r=>{delete r.scales[0].work.work_package_application_costs.samples[0].store_work.artifact_decode.input_bytes;},
    r=>{r.scales[0].work.work_package_application_costs.samples[0].error='committed; publication failed';},
    r=>{r.scales[0].work.work_package_application_costs.samples[0].refresh_ns=null;},
    r=>{for(const sample of r.scales[0].work.work_package_application_costs.samples) sample.store_work.current_restore_calls=[];
      r.scales[0].work.application_open_store_work.current_restore_calls=[];
      for(const sample of r.scales[0].work.application_mutation_diagnostic.samples)
        sample.store_work.current_restore_calls.forEach(row=>row.completed=false);},
  ]) {
    for(const mode of ['strict','collect']) {
      const report=benchmarkFixture(mode);mutate(report);
      const result=verifyBenchmarkFixture(report);
      assert.equal(result.accepted,false);assert(result.failures.length>0);
      assert.deepEqual(result.report,report); // missing/partial data is not repaired
    }
  }
  for(const mutate of [
    r=>{r.scales[0].work.work_package_application_costs.samples[0].store_work.store_io.written_bytes=-1;},
    r=>{r.scales[0].work.checkpoint_events.mutation_application_ns='1';},
    r=>{r.scales[0].work.application_open_store_work.current_restore_calls[0].elapsed_ns=0.5;},
    r=>{r.scales[0].work.work_package_application_costs.samples[0].index=1;},
    r=>{r.scales[0].timing.setup_ns=-1;},
    r=>{r.scales[0].work.application_open_phases.fallbacks=[['cache',0]];},
    r=>{r.scales[0].work.work_package_mutation_phases[0].refresh_phases.phase_ns=[['read',-1]];},
    r=>{r.scales[0].work.checkpoint_bytes.mutation_entry='fresh_cli';},
  ]) {const report=benchmarkFixture();mutate(report);assert.throws(()=>verifyBenchmarkFixture(report));}
});

const witnessModule='keelume_app::compile::store_compilation_contract';
const replaySupport='keelume_app::compile::verified_replay_support';
const command=['test','-p','keelume-app','--lib','--release','--offline','--locked','compile::store_compilation_contract::'];
const rulesFor=()=>{
  const id='keelume-app/lib/keelume_app';
  const owners=[
    {id:id+'::<root>',prefix:'keelume_app',root_only:true,class:'production'},
    {id:id+'::compile',prefix:'keelume_app::compile',root_only:true,class:'production'},
    {id:id+'::contract',prefix:witnessModule,root_only:false,class:'test-adapter'},
    {id:id+'::replay-support',prefix:replaySupport,root_only:false,class:'test-adapter'},
  ];
  const modules=[
    {module:'keelume_app',owner:owners[0].id},
    {module:'keelume_app::compile',owner:owners[1].id},
    {module:witnessModule,owner:owners[2].id},
    {module:witnessModule+'::support',owner:owners[2].id},
    {module:replaySupport,owner:owners[3].id},
  ];
  return {
    targets:[{id,package:'keelume-app',kind:'lib',name:'keelume_app',crate_name:'keelume_app',
      manifest:'crates/keelume-app/Cargo.toml',src:'crates/keelume-app/src/lib.rs',test:true,
      disposition:'analyze',owners,modules}],
    configurations:['debug','release'].map(profile=>({
      id:`${id}/test/${profile}`,target:id,profile,test:true,required:true,
      debug_assertions:profile==='debug',modules:modules.map(row=>row.module),
    })),
  };
};

const testNames=[
  'cold_compile_runtime_contract','store_compilation_contract',
  'verified_replay_equivalence_contract','verified_replay_failure_mapping_contract',
].map(name=>'compile::store_compilation_contract::'+name);
const execution=()=>({status:0,signal:null,stdout:'running 4 tests\n'+
  testNames.map(name=>`test ${name} ... ok\n`).join('')+
  '\ntest result: ok. 4 passed; 0 failed; 0 ignored; 0 measured; 17 filtered out; finished in 1.00s\n'});

test('direct execution still validates commands rather than returning an empty success',()=>{
  const entry=fileURLToPath(new URL('../check.mjs',import.meta.url));
  const temporary=mkdtempSync(join(tmpdir(),'keelume-release-witness-'));
  try {
    const linked=join(temporary,'check.mjs');symlinkSync(entry,linked);
    // Preserve-main can also arrive through NODE_OPTIONS. A linked checkout
    // keeps relative module imports valid while retaining the entry spelling.
    const checkout=join(temporary,'checkout');
    symlinkSync(fileURLToPath(new URL('../../../',import.meta.url)),checkout);
    const linkedCheckout=join(checkout,'tools/architecture/check.mjs');
    for(const [args,env] of [
      [[entry],process.env],
      [[linked],process.env],
      [['--preserve-symlinks-main',linkedCheckout],process.env],
      [[linkedCheckout],{...process.env,NODE_OPTIONS:'--preserve-symlinks-main'}],
    ]) {
      const result=spawnSync(process.execPath,args,{encoding:'utf8',env});
      assert.equal(result.status,1,JSON.stringify(args));
      assert.match(result.stderr,/usage: cargo xtask check/);
    }
  } finally {rmSync(temporary,{recursive:true});}
});

test('current rules either bind the exact App witness or explicitly reject the retired target',()=>{
  const rules=JSON.parse(readFileSync(new URL('../../../architecture/rules.json',import.meta.url),'utf8'));
  if(rules.targets.some(t=>t.kind==='test'&&t.name==='store_compilation_contract')) {
    // The checked-in RF-002 inventory is still old during this bounded change.
    // A passing fixture asserts its rejection, never actual architecture success.
    assert.throws(()=>releaseStoreWitnessCommand(rules),/architecture incomplete:/);
  } else {
    assert.deepEqual(releaseStoreWitnessCommand(rules),command);
  }
});

test('the reviewed App lib module replaces the standalone integration target',()=>{
  assert.deepEqual(releaseStoreWitnessCommand(rulesFor()),command);
  assert(!command.includes('--exact'));
  for(const packageName of ['keelume-engine','keelume-app']) {
    const rules=rulesFor();
    rules.targets=[{id:`${packageName}/test/store_compilation_contract`,package:packageName,
      kind:'test',name:'store_compilation_contract',disposition:'analyze'}];
    assert.throws(()=>releaseStoreWitnessCommand(rules),/architecture incomplete:/);
  }
});

test('missing, ambiguous, or excluded witness targets fail closed',()=>{
  for(const mutate of [
    r=>{r.targets=[];},
    r=>{r.targets.push(structuredClone(r.targets[0]));},
    r=>{r.targets[0].disposition='tool';},
    r=>{r.targets[0].package='keelume-engine';},
    r=>{r.targets[0].kind='test';},
    r=>{r.targets[0].id='other';},
    r=>{r.targets[0].crate_name='other';},
    r=>{r.targets[0].manifest='other/Cargo.toml';},
    r=>{r.targets[0].src='other/lib.rs';},
    r=>{r.targets[0].test=false;},
    r=>{r.targets.push({kind:'test',name:'store_compilation_contract'});},
  ]) {
    const rules=rulesFor();mutate(rules);
    assert.throws(()=>releaseStoreWitnessCommand(rules),/architecture incomplete:/);
  }
});

test('exact witness modules cannot be absent, ambiguous, or attributed to production',()=>{
  for(const mutate of [
    r=>{r.targets[0].modules=r.targets[0].modules.filter(m=>m.module!==witnessModule);},
    r=>{r.targets[0].modules=r.targets[0].modules.filter(m=>m.module!==witnessModule+'::support');},
    r=>{r.targets[0].modules=r.targets[0].modules.filter(m=>m.module!==replaySupport);},
    r=>{r.targets[0].owners[2].class='production';},
    r=>{r.targets[0].owners[3].class='production';},
    r=>{r.targets[0].owners[2].prefix='keelume_app::compile';r.targets[0].owners.splice(1,1);},
    r=>{r.targets[0].modules.push({...r.targets[0].modules[2]});},
    r=>{r.targets[0].owners.push({...r.targets[0].owners[2],id:'ambiguous-owner'});},
    r=>{r.targets[0].modules[2].owner='missing-owner';},
  ]) {
    const rules=rulesFor();mutate(rules);
    assert.throws(()=>releaseStoreWitnessCommand(rules),/architecture incomplete:/);
  }
});

test('both required test configurations retain their exact debug assertions and module inventory',()=>{
  for(const index of [0,1]) for(const mutate of [
    (r,c)=>{r.configurations=r.configurations.filter(x=>x!==c);},
    (_,c)=>{c.required=false;},
    (_,c)=>{c.profile='other';},
    (_,c)=>{c.test=false;},
    (_,c)=>{c.debug_assertions=!c.debug_assertions;},
    (_,c)=>{c.id='other';},
    (_,c)=>{c.target='other';},
    (r,c)=>{r.configurations.push({...c});},
    (_,c)=>{c.modules=c.modules.filter(m=>m!==witnessModule);},
    (_,c)=>{c.modules=c.modules.filter(m=>m!==witnessModule+'::support');},
    (_,c)=>{c.modules=c.modules.filter(m=>m!==replaySupport);},
    (_,c)=>{c.modules.push(witnessModule);},
    (_,c)=>{delete c.modules;},
  ]) {
    const rules=rulesFor();mutate(rules,rules.configurations[index]);
    assert.throws(()=>releaseStoreWitnessCommand(rules),/architecture incomplete:/);
  }
});

test('release execution requires the exact four successful names and one complete result summary',()=>{
  const result=execution();
  result.stdout='test '+testNames[0]+' has been running for over 60 seconds\n'+result.stdout;
  assert.deepEqual(verifyReleaseStoreWitness(result),{tests:testNames,passed:4,failed:0,ignored:0});
});

test('exit zero cannot hide zero, partial, extra, ignored, failed, or different tests',()=>{
  for(const mutate of [
    r=>{r.status=1;},
    r=>{r.signal='SIGTERM';},
    r=>{r.stdout='';},
    r=>{delete r.stdout;},
    r=>{r.stdout=r.stdout.replace('4 passed','0 passed');},
    r=>{r.stdout=r.stdout.replace('4 passed','3 passed');},
    r=>{r.stdout=r.stdout.replace('4 passed','5 passed');},
    r=>{r.stdout=r.stdout.replace('0 failed','1 failed');},
    r=>{r.stdout=r.stdout.replace('0 ignored','1 ignored');},
    r=>{r.stdout=r.stdout.replace('0 measured','1 measured');},
    r=>{r.stdout=r.stdout.replace('test result: ok','test result: FAILED');},
    r=>{r.stdout=r.stdout.replace(`test ${testNames[0]} ... ok\n`,'');},
    r=>{r.stdout=r.stdout.replace(testNames[0],testNames[1]);},
    r=>{r.stdout=r.stdout.replace(testNames[0],'other::cold_compile_runtime_contract');},
    r=>{r.stdout=r.stdout.replace(' ... ok',' ... ignored');},
    r=>{r.stdout=r.stdout.replace(' ... ok',' ... FAILED');},
    r=>{r.stdout+=`test extra::test ... ok\n`;},
    r=>{r.stdout+=r.stdout.slice(r.stdout.indexOf('test result:'));},
  ]) {
    const result=execution();mutate(result);
    assert.throws(()=>verifyReleaseStoreWitness(result),/architecture incomplete:/);
  }
});


test('benchmark path witness requires its actual nonzero completion independently of diagnostic delivery',()=>{
  const name='compile::v01_benchmark::ng008_benchmark_run_directory_witness';
  const stdout='running 1 test\ntest '+name+' ... ok\n\ntest result: ok. 1 passed; 0 failed; 0 ignored; 0 measured; 5 filtered out; finished in 0.01s\n';
  const result={status:0,signal:null,capture_complete:true,stdout};
  assert.equal(verifyBenchmarkRunPath(result).passed,1);
  assert.equal(verifyBenchmarkRunPath({...result,diagnostic_complete:false,diagnostic_error:'EPIPE'}).passed,1);
  assert.throws(()=>verifyBenchmarkRunPath({...result,stdout:'test result: ok. 0 passed; 0 failed; 0 ignored; 0 measured; 6 filtered out; finished in 0.01s\n'}));
  assert.throws(()=>verifyBenchmarkRunPath({...result,stdout:stdout.replace(name,'another_test')}));
  assert.throws(()=>verifyBenchmarkRunPath({...result,capture_complete:false,error:'controlled raw capture failure'}));
});
