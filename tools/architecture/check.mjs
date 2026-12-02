import {mkdirSync,mkdtempSync,readdirSync,realpathSync,readFileSync,lstatSync,openSync,readSync,closeSync,fstatSync,fsyncSync,ftruncateSync,writeSync,constants} from 'node:fs';
import {createHash} from 'node:crypto';
import {changeNativeSource,retireArchitectureFacts,closeStandaloneCargo,bindStandaloneTerminal,finishStandaloneCargo,retireCargoOutputs,nextestBuildMessages,selectBuildGeneration,createRunGeneration,acquireRunGeneration,createParserInputs,retirePublishedParserInputs,bindRunOutcome} from './retention.mjs';
import {isDeepStrictEqual} from 'node:util';
import {join,dirname,basename,isAbsolute,relative} from 'node:path';
import {fileURLToPath} from 'node:url';
import {performance} from 'node:perf_hooks';
import {freemem,totalmem} from 'node:os';
import {ROOT,PIN,setup,analyze,metadata,inventory,json,save,demand,execute,commandCompleted,parseFacts,sourceIdentity,fileHash,hash,artifactReferences,
  producerDirectory,withProducerReport,producerOriginals,producerCommand,publishBuildReceipt,invokeNextestParser,referenceParserInputs,prepareRunnerOutput,assertRunnerBuildPath,assertRunnerRunPath} from './runner.mjs';
import {validateInventory,projectGraph,ownerIndex} from './ownership.mjs';
import {evaluateGraph,checkDeclarations} from './policy.mjs';
import {selectedRlibCompiler,nextestDebugPlan,standaloneInstalledInputs,privateIncrementalDefault,prepareInstalledBinary,verifyInstalledBinary,prepareProductCompiler} from './installed-binary.mjs';
import {verificationInputs,verificationChanges,verifyDocuments,observeVerificationReports,publishVerificationRework,observeScopeRevision,verificationRawArtifacts,verifyTestBinaries} from './runner.mjs';
import {planVerification,resolveVerification,validateNextestInventory,validateNextestSelection,bindNextestResults,verifyExecutionResults,
  verificationDigest,verificationBasis,verificationOutcomeRecord,assessVerificationRepeat,verificationCostComparison,
  scopeRevisionSignal,classifyVerificationRetention,decodeRustdocList,verifyRustdocResults} from './verification.mjs';

const storeWitnessModule='keelume_app::compile::store_compilation_contract';
const storeReplaySupport='keelume_app::compile::verified_replay_support';
const storeWitnessModules=[storeWitnessModule,storeWitnessModule+'::support',storeReplaySupport];
const storeWitnessFilter='compile::store_compilation_contract::';
const storeWitnessTests=[
  'cold_compile_runtime_contract','store_compilation_contract',
  'verified_replay_equivalence_contract','verified_replay_failure_mapping_contract',
].map(name=>storeWitnessFilter+name);

// This names the reviewed App lib witness, not an arbitrary replacement target.
// Inventory/facts validation still binds it to actual Cargo/compiler inputs.
export function releaseStoreWitnessCommand(rules) {
  const targets=rules.targets.filter(t=>t.package==='keelume-app'&&t.kind==='lib'&&t.name==='keelume_app');
  demand(targets.length===1,'expected one keelume-app lib release witness target');
  demand(!rules.targets.some(t=>t.kind==='test'&&t.name==='store_compilation_contract'),
    'retired store_compilation_contract integration target must not replace or coexist with the App lib witness');
  const target=targets[0];
  demand(target.id==='keelume-app/lib/keelume_app'&&target.crate_name==='keelume_app'&&
    target.manifest==='crates/keelume-app/Cargo.toml'&&target.src==='crates/keelume-app/src/lib.rs'&&
    target.test===true&&target.disposition==='analyze','release witness must be the analyzed App lib test target');
  const index=ownerIndex(target);
  for(const module of storeWitnessModules) {
    const owner=index.owners.get(index.modules.get(module));
    demand(owner?.class==='test-adapter'&&
      (module.endsWith('::support')?owner.prefix===storeWitnessModule||owner.prefix===module:owner.prefix===module),
      `release witness needs exact adapter ownership for ${module}`);
  }
  for(const [profile,debug] of [['debug',true],['release',false]]) {
    const configurations=rules.configurations.filter(c=>c.target===target.id&&c.profile===profile&&c.test===true);
    demand(configurations.length===1&&configurations[0].id===`${target.id}/test/${profile}`&&
      configurations[0].required===true&&configurations[0].debug_assertions===debug,
      `store_compilation_contract ${profile}/test configuration must remain required with exact debug_assertions`);
    const modules=configurations[0].modules;
    demand(Array.isArray(modules)&&new Set(modules).size===modules.length&&
      storeWitnessModules.every(module=>modules.includes(module)),
      `store_compilation_contract ${profile}/test module inventory is incomplete`);
  }
  // A module prefix is a libtest substring filter, never an --exact test name.
  return ['test','-p','keelume-app','--lib','--release','--offline','--locked',storeWitnessFilter];
}

function libtestOutput(stdout) {
  const summaries=[...stdout.matchAll(/^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out; finished in [^\r\n]+$/gm)];
  const tests=[...stdout.matchAll(/^test ([^\r\n]+) \.\.\. (ok|FAILED|ignored[^\r\n]*)$/gm)];
  return {summaries,tests};
}

function passedNamedLibtest(stdout,name) {
  const {summaries,tests}=libtestOutput(stdout);
  return summaries.length===1&&isDeepStrictEqual(summaries[0].slice(1,6),['ok','1','0','0','0'])&&
    tests.length===1&&tests[0][1]===name&&tests[0][2]==='ok';
}

export function verifyReleaseStoreWitness(result) {
  demand(result.status===0&&result.signal==null&&typeof result.stdout==='string',
    'release Store witness process failed or has no test output');
  const {summaries,tests}=libtestOutput(result.stdout);
  demand(summaries.length===1&&summaries[0][1]==='ok'&&summaries[0][2]==='4'&&
    summaries[0][3]==='0'&&summaries[0][4]==='0'&&summaries[0][5]==='0',
    'release Store witness must report exactly 4 passed, 0 failed, 0 ignored and 0 measured');
  demand(tests.length===4&&tests.every(row=>row[2]==='ok')&&
    JSON.stringify(tests.map(row=>row[1]).sort())===JSON.stringify(storeWitnessTests),
    'release Store witness did not pass the exact four App lib tests');
  return {tests:storeWitnessTests,passed:4,failed:0,ignored:0};
}

// Runtime identity and newly emitted benchmark journals use the current Keelume contract.
// The fixed RF scale fixture retains its source bytes and declared input keys.
const benchmarkModule='keelume_app::compile::v01_benchmark';
const benchmarkTest='compile::v01_benchmark::v01_benchmark';
const ng003BenchmarkTest='compile::v01_benchmark::ng003_benchmark';
const benchmarkRunPathTest='compile::v01_benchmark::ng008_benchmark_run_directory_witness';
const ng003BenchmarkKind='ng003-public-operation-benchmark';
const ng003ReviewScaleKind='ng003-review-scale-benchmark';
const ng003RFProbeKind='ng003-rf-declaration-probe';
const ng003RFHistoryKind='ng003-rf-review-history';
const ng003RFCountKind='ng003-rf-count-history';
const ng003RFFirstKind='ng003-rf-first-feedback';
const ng003RFFirstReadableName='ng003-rf-first-feedback-first-readable.json';
const ng003RFReadableName='ng003-rf-declaration-probe-A-bridge-readable.json';
const ng003RFHistoryReadableNames=['first','N10000','N100000'].map(label=>`ng003-rf-review-history-${label}-readable.json`);
const ng003Lanes=['plan_query','work_package_query','preparation_context','review_packet',
  'work_package_save_readable','work_package_save_exact','review_record_readable','review_correct_readable','operation_exact','operation_missing'];

export function benchmarkOptions(args) {
  let suite='ng003',mode='strict',suiteSeen=false,collectSeen=false,workload;
  for(let i=0;i<args.length;i++) {
    if(args[i]==='--collect'&&!collectSeen) {mode='collect';collectSeen=true;}
    else if(args[i]==='--suite'&&!suiteSeen) {suite=args[++i];suiteSeen=true;}
    else if(args[i]==='--workload'&&workload===undefined) {
      workload=args[++i];
      demand(['review-scale','rf-declaration-probe','rf-review-history','rf-first-feedback','rf-count-history'].includes(workload),'unknown closed NG003 workload');
    }
    else demand(false,'usage: benchmark [--suite ng003] [--collect] [--workload review-scale|rf-declaration-probe|rf-review-history|rf-first-feedback|rf-count-history]');
  }
  demand(suite==='ng003','the supported benchmark suite is ng003; RF results retain their original report format');
  demand(workload===undefined||suite==='ng003'&&mode==='collect',
    'bounded NG003 workloads require --suite ng003 --collect');
  return {suite,mode,...(workload===undefined?{}:{workload})};
}

// V04 retains its dedicated release verifier; full calls it after debug tests.
export function releaseBenchmarkCommand(rules,suite='ng003') {
  demand(suite==='ng003','the supported benchmark suite is ng003');
  const targets=rules.targets.filter(t=>t.package==='keelume-app'&&t.kind==='lib'&&t.name==='keelume_app');
  demand(targets.length===1&&!rules.targets.some(t=>t.name==='v01_benchmark'),
    'V04 requires the App lib witness and retirement of the harness benchmark target');
  const target=targets[0];
  demand(target.id==='keelume-app/lib/keelume_app'&&target.crate_name==='keelume_app'&&
    target.manifest==='crates/keelume-app/Cargo.toml'&&target.src==='crates/keelume-app/src/lib.rs'&&
    target.test===true&&target.disposition==='analyze','V04 must use the analyzed App lib test target');
  const index=ownerIndex(target),owner=index.owners.get(index.modules.get(benchmarkModule));
  demand(owner?.class==='test-adapter'&&owner.prefix===benchmarkModule,
    'V04 needs exact benchmark test-adapter ownership');
  const configurations=rules.configurations.filter(c=>c.target===target.id);
  const releases=configurations.filter(c=>c.profile==='release'&&c.test===true);
  demand(releases.length===1&&releases[0].id===`${target.id}/test/release`&&
    releases[0].required===true&&releases[0].debug_assertions===false&&
    Array.isArray(releases[0].modules)&&releases[0].modules.includes(benchmarkModule),
    'V04 requires the exact App release/test configuration and benchmark module');
  demand(configurations.filter(c=>c!==releases[0]).every(c=>
    Array.isArray(c.modules)&&!c.modules.includes(benchmarkModule)),
    'V04 benchmark must not be registered in ordinary debug or production configurations');
  // --show-output preserves the existing JSON report without interleaving the
  // libtest name/result line; missing fixtures/receipts never skip the test.
  return ['test','--offline','--locked','--release','-p','keelume-app','--lib','--target',PIN.host,
    ng003BenchmarkTest,'--','--exact','--show-output','--test-threads=1'];
}

// Compile separately so Darwin time excludes compilation. Runtime prerequisite
// probes remain included. Select the emitted artifact, not a guessed filename.
export function selectBenchmarkExecutable(result,external) {
  demand(result.status===0&&commandCompleted(result),'V04 libtest build failed or capture incomplete');
  const messages=result.stdout.trim().split(/\r?\n/).filter(Boolean).map(line=>JSON.parse(line));
  const finished=messages.filter(m=>m.reason==='build-finished');
  const artifacts=messages.filter(m=>m.reason==='compiler-artifact'&&m.executable);
  demand(finished.length===1&&finished[0].success===true&&artifacts.length===1,
    'V04 requires one executable from a successful Cargo build');
  const artifact=artifacts[0];
  demand(artifact.manifest_path===join(ROOT,'crates/keelume-app/Cargo.toml')&&
    artifact.target.name==='keelume_app'&&JSON.stringify(artifact.target.kind)==='["lib"]'&&
    artifact.target.src_path===join(ROOT,'crates/keelume-app/src/lib.rs')&&
    artifact.profile.test===true&&artifact.profile.debug_assertions===false&&artifact.profile.opt_level==='3',
    'V04 executable must be this workspace App release libtest');
  const executable=artifact.executable;
  demand(external.startsWith('/')&&dirname(executable)===join(external,PIN.host,'release/deps')&&
    /^keelume_app-[a-f0-9]+$/.test(basename(executable))&&realpathSync(executable)===executable,
    'V04 executable is not the exact external libtest output');
  return {artifact,executable,digest:fileHash(executable)};
}

export function verifyBenchmarkRunPath(result) {
  demand(result.status===0&&commandCompleted(result)&&typeof result.stdout==='string',
    'benchmark run-directory witness failed or capture incomplete');
  demand(passedNamedLibtest(result.stdout,benchmarkRunPathTest),
    'benchmark run-directory witness needs exactly its one passed test, zero failed/ignored/measured');
  return {test:benchmarkRunPathTest,passed:1,failed:0,ignored:0,measured:0,
    scope:'Selected run-directory acceptance/refusal only; not a benchmark or performance observation.'};
}

export function benchmarkRuntimeMemory(stderr) {
  const rows=[...stderr.matchAll(/^\s*(\d+)\s+maximum resident set size\s*$/gm)];
  demand(rows.length===1&&Number.isSafeInteger(Number(rows[0][1]))&&Number(rows[0][1])>0,
    'V04 missing or malformed Darwin time maximum RSS');
  return {maximum_rss_bytes:Number(rows[0][1]),provider:'/usr/bin/time -l (Darwin rusage)',
    scope:'Whole release libtest runtime across both scales, including fixture/setup/audit/recovery, runtime prerequisite/version probes and waited-child accounting; excludes Cargo/rustc compilation. Not per-operation, per-scale, or simultaneous process-tree peak.'};
}

function benchmarkReports(stdout,suite='rf',workload='public-history') {
  return (stdout??'').split(/\r?\n/).filter(line=>line.startsWith('{')).flatMap(line=>{
    try {
      const value=JSON.parse(line);
      const selected=suite==='rf'?value.schema_version===2&&value.fixture&&value.scales:
        workload==='review-scale'?value.schema_version===2&&value.kind===ng003ReviewScaleKind:
        workload==='rf-declaration-probe'?value.schema_version===1&&value.kind===ng003RFProbeKind:
        workload==='rf-review-history'?value.schema_version===1&&value.kind===ng003RFHistoryKind:
        workload==='rf-first-feedback'?value.schema_version===1&&value.kind===ng003RFFirstKind:
        workload==='rf-count-history'?value.schema_version===1&&value.kind===ng003RFCountKind:
          value.schema_version===1&&value.kind===ng003BenchmarkKind;
      return selected?[value]:[];
    }
    catch {return [];}
  });
}

// Bind the diagnostic summary to retained files from this runner's output only.
// Incomplete files remain in the saved original report; they cannot earn a pass.
function verifyEvidenceRawOutput(row,directory,label) {
  const root=realpathSync(directory);
  const bytes={};
  for(const key of ['trace','stdout','stderr']) {
    const raw=row[key];
    demand(raw&&typeof raw.path==='string'&&isAbsolute(raw.path)&&
      /^sha256:[a-f0-9]{64}$/.test(raw.digest),'V04 missing raw Evidence output: '+label+'/'+key);
    const path=realpathSync(raw.path),rel=relative(root,path);
    demand(rel!==''&&rel!=='..'&&!rel.startsWith('../')&&!isAbsolute(rel),
      'V04 raw Evidence output outside run directory: '+label+'/'+key);
    bytes[key]=readFileSync(path);
    demand('sha256:'+hash(bytes[key])===raw.digest,'V04 raw Evidence digest mismatch: '+label+'/'+key);
  }
  if(row.error==null) demand(JSON.parse(bytes.stdout.toString('utf8')).ok===true,
    'V04 raw public operation did not succeed: '+label);
  demand(Number.isSafeInteger(row.trace.bytes)&&row.trace.bytes===bytes.trace.length&&
    bytes.trace.length>0&&bytes.trace.at(-1)===10,'V04 raw Evidence trace length/truncation: '+label);
  const sessions=new Map(),commands=new Map();
  let elapsed=0;
  for(const line of bytes.trace.toString('utf8').trimEnd().split('\n')) {
    const event=JSON.parse(line);
    demand(event&&typeof event.event==='string','V04 malformed Git trace row: '+label);
    if(!['start','cmd_name','exit'].includes(event.event))continue;
    demand(typeof event.sid==='string'&&event.sid.length>0,'V04 missing Git trace session: '+label);
    if(event.event==='start') {
      demand(!sessions.has(event.sid),'V04 duplicate Git trace start: '+label);
      sessions.set(event.sid,{commands:0,ended:false});
    } else {
      const session=sessions.get(event.sid);
      demand(session&&!session.ended,'V04 unmatched Git trace event: '+label);
      if(event.event==='cmd_name') {
        demand(typeof event.name==='string'&&event.name.length>0,'V04 malformed Git command: '+label);
        session.commands++;
        commands.set(event.name,(commands.get(event.name)??0)+1);
      } else {
        demand(typeof event.t_abs==='number'&&Number.isFinite(event.t_abs)&&event.t_abs>=0,
          'V04 malformed Git elapsed time: '+label);
        elapsed+=event.t_abs;
        session.ended=true;
      }
    }
  }
  demand(sessions.size>0&&[...sessions.values()].every(s=>s.ended&&s.commands>0),
    'V04 incomplete Git trace: '+label);
  const canonical=value=>JSON.stringify([...value].sort(([a],[b])=>a.localeCompare(b)));
  demand(row.git_commands&&typeof row.git_commands==='object'&&!Array.isArray(row.git_commands)&&
    Object.values(row.git_commands).every(n=>Number.isSafeInteger(n)&&n>=0)&&
    row.git_starts===sessions.size&&canonical(Object.entries(row.git_commands))===canonical(commands)&&
    row.git_internal_seconds_sum===elapsed,'V04 raw Git trace summary mismatch: '+label);
}

// Concrete V04 observation contract, not a general telemetry schema. Missing
// work remains a diagnostic gap; malformed supplied measurements are rejected.
// Zero is valid for an observed warm path, never a substitute for an absent probe.
function verifyBenchmarkCosts(scale,mode,failures,rawDirectory) {
  const gap=label=>failures.push(`${scale.events}: missing cost observation ${label}`);
  const nonnegative=value=>Number.isSafeInteger(value)&&value>=0;
  const fields={
    store_io:['completed_reads','completed_range_reads','completed_read_bytes','failed_reads',
      'write_chunks','written_bytes','runtime_write_chunks','runtime_written_bytes'],
    artifact_decode:['attempts','input_bytes'],
    history:['summary_scans','checked_bucket_reads','checked_bucket_bytes','decoded_rows',
      'decoded_locator_rows','generation_source_checks','current_summary_bucket_reads',
      'current_summary_bucket_bytes','canonical_range_reads','canonical_range_bytes'],
    replay:['cache_candidate_decodes','authority_stamp_set_observations','ledger_raw_hashes',
      'full_authority_scans','event_decodes'],
  };
  const snapshot=(value,label)=>{
    if(value==null) {gap(label);return;}
    demand(typeof value==='object'&&!Array.isArray(value),`V04 malformed cost snapshot: ${label}`);
    for(const [group,keys] of Object.entries(fields)) {
      if(value[group]==null) {gap(`${label}/${group}`);continue;}
      for(const key of keys) {
        if(value[group][key]==null) gap(`${label}/${group}/${key}`);
        else demand(nonnegative(value[group][key]),`V04 invalid cost ${label}/${group}/${key}`);
      }
    }
    if(value.current_restore_calls==null) {gap(`${label}/current_restore_calls`);return;}
    demand(Array.isArray(value.current_restore_calls),`V04 malformed restore costs: ${label}`);
    for(const row of value.current_restore_calls) {
      demand(row&&typeof row.boundary==='string'&&row.boundary.length>0&&
        ['input_rows','payload_bytes','elapsed_ns'].every(k=>nonnegative(row[k]))&&
        (row.changed_owner_delta_bytes===null||nonnegative(row.changed_owner_delta_bytes))&&
        typeof row.completed==='boolean',`V04 invalid restore cost: ${label}`);
      // A failed qualification can legitimately precede a successful fallback;
      // preserve it without claiming a completed root rebuild or operation failure.
    }
  };
  const timing=(row,key,label)=>{
    if(row?.[key]==null) gap(`${label}/${key}`);
    else demand(nonnegative(row[key]),`V04 invalid cost duration: ${label}/${key}`);
  };
  const text=(row,key,label)=>{
    if(row?.[key]==null) gap(`${label}/${key}`);
    else demand(typeof row[key]==='string'&&row[key].length>0,`V04 invalid cost scope: ${label}/${key}`);
  };
  const producerStats=(value,label)=>{
    if(value==null) {gap(label);return;}
    demand(typeof value==='object'&&!Array.isArray(value),`V04 malformed producer costs: ${label}`);
    for(const key of ['store_replays','ledger_events_seen','evidence_records_seen','git_paths_resolved',
      'git_blobs_hashed','input_bytes_hashed','reuse_candidates_seen','reuse_field_comparisons',
      'plan_steps_emitted','prerequisite_edges_emitted','semantic_witness_root_visits','work_units']) {
      if(value[key]==null) gap(`${label}/${key}`);
      else demand(nonnegative(value[key]),`V04 invalid producer cost: ${label}/${key}`);
    }
  };
  const phases=(value,label)=>{
    if(value==null) {gap(label);return;}
    if(value.full_acquisitions==null) gap(`${label}/full_acquisitions`);
    else demand(nonnegative(value.full_acquisitions),`V04 invalid acquisition count: ${label}`);
    for(const key of ['fallbacks','phase_ns']) {
      if(value[key]==null) {gap(`${label}/${key}`);continue;}
      demand(Array.isArray(value[key])&&value[key].every(row=>Array.isArray(row)&&row.length===2&&
        typeof row[0]==='string'&&row[0].length>0&&(key==='phase_ns'?nonnegative(row[1]):
          row[1]===null||typeof row[1]==='string'&&row[1].length>0)),`V04 malformed phase observations: ${label}/${key}`);
    }
  };
  const samples=(rows,count,label,inspect)=>{
    if(rows==null) {gap(label);return;}
    demand(Array.isArray(rows)&&rows.length<=count,`V04 malformed cost samples: ${label}`);
    if(rows.length!==count) gap(`${label} (${rows.length}/${count})`);
    rows.forEach((row,index)=>{
      demand(row&&row.index===index,`V04 invalid cost sample index: ${label}`);
      if(row.error!=null) {
        demand(typeof row.error==='string'&&row.error.length>0,`V04 malformed cost failure: ${label}`);
        failures.push(`${scale.events}/${label}/${index}: ${row.error}`);
      }
      inspect(row,`${label}/${index}`);
    });
  };
  const work=scale.work;
  if(work==null) {gap('work');return;}
  demand(typeof work==='object'&&!Array.isArray(work),'V04 malformed cost inventory');
  for(const key of ['setup_ns','full_audit_ns','initial_recovery_ns','application_open_ns',
    'runtime_publication_ns','checkpoint_events_setup_ns','checkpoint_bytes_setup_ns','total_ns'])
    timing(scale.timing,key,'timing');
  if(scale.cost_limitations==null) gap('cost_limitations');
  else demand(Array.isArray(scale.cost_limitations)&&scale.cost_limitations.length>0&&
    scale.cost_limitations.every(value=>typeof value==='string'&&value.length>0),'V04 malformed cost limitations');
  for(const key of ['scope','current_restore_scope','replay_scope','root_summary_scope']) text(work,key,'work');
  snapshot(work.application_open_store_work,'application_open');
  phases(work.application_open_phases,'application_open_phases');
  snapshot(work.warm_active_query_aggregate,'warm_active_query');
  const count=mode==='collect'?3:20;
  const appends=scale.timing?.external_append_samples_ns;
  if(appends==null) gap('timing/external_append_samples_ns');
  else {
    demand(Array.isArray(appends)&&appends.length<=count&&appends.every(nonnegative),'V04 malformed external append timings');
    if(appends.length!==count) gap('timing/external_append_samples_ns (partial)');
  }
  samples(work.work_package_mutation_phases,count,'work_package_mutation_phases',(row,label)=>{
    for(const key of ['expected_root_query_ns','mutation_cli_ns','refresh_ns','read_query_ns']) timing(row,key,label);
    snapshot(row.refresh_and_read_store_work,`${label}/refresh_and_read`);
    phases(row.refresh_phases,`${label}/refresh_phases`);
  });
  samples(work.external_append_phases,count,'external_append_phases',(row,label)=>{
    for(const key of ['expected_root_query_ns','mutation_cli_ns']) timing(row,key,label);
    snapshot(row.refresh_store_work,`${label}/refresh`);
    phases(row.refresh_phases,`${label}/refresh_phases`);
  });
  for(const lane of ['application_mutation_diagnostic','work_package_application_costs']) {
    const diagnostic=work[lane];
    if(diagnostic==null) gap(lane);
    else {
      demand(diagnostic.diagnostic_only===true,`V04 cost supplement must stay diagnostic: ${lane}`);
      text(diagnostic,lane==='work_package_application_costs'?'scope':'source',lane);
      text(diagnostic,'phase_output',lane);
    }
    samples(work[lane]?.samples,3,lane,(row,label)=>{
      for(const key of ['expected_root_query_ns','mutation_application_ns']) timing(row,key,label);
      snapshot(row.store_work,`${label}/mutation`);
      if(lane==='work_package_application_costs') {
        timing(row,'refresh_ns',label);
        snapshot(row.refresh_store_work,`${label}/refresh`);
        if(row.refresh_error!=null) {
          demand(typeof row.refresh_error==='string'&&row.refresh_error.length>0,'V04 malformed refresh cost failure');
          failures.push(`${scale.events}/${label}/refresh: ${row.refresh_error}`);
        }
      }
    });
  }
  for(const lane of ['checkpoint_events','checkpoint_bytes']) {
    const row=work[lane];
    if(row?.mutation_entry==null) gap(`${lane}/mutation_entry`);
    else demand(row.mutation_entry==='public_application',`V04 incorrect checkpoint cost entry: ${lane}`);
    text(row,'scope',lane);
    phases(row?.setup_read_diagnostics,`${lane}/setup_read_diagnostics`);
    for(const key of ['mutation_application_ns','refresh_ns']) timing(row,key,lane);
    snapshot(row?.mutation_store_work,`${lane}/mutation`);
    snapshot(row?.refresh_store_work,`${lane}/refresh`);
  }
  // Successful preparations contain the complete summary-root work; empty
  // arrays alone cannot prove this cost. Other root paths remain explicitly
  // outside this observation, not implicitly measured by these envelopes.
  const restores=[work.application_open_store_work,
    ...(work.work_package_application_costs?.samples??[]).map(row=>row.store_work),
    ...(work.application_mutation_diagnostic?.samples??[]).map(row=>row.store_work)]
    .flatMap(value=>value?.current_restore_calls??[]);
  for(const owner of ['planning','work_package_spec','attempt','finding'])
    if(!restores.some(row=>row.completed&&row.boundary.startsWith(owner+'.')&&row.boundary.endsWith('.prepare')))
      gap(`${owner} successful summary-root prepare`);
  const evidence=work.evidence_reads;
  if(evidence==null) {gap('evidence_reads');return;}
  demand(evidence.diagnostic_only===true&&evidence.p95_ns===null,'V04 Evidence costs are diagnostic, not p95');
  text(evidence,'scope','evidence_reads');
  demand(Array.isArray(evidence.unmeasured)&&evidence.unmeasured.length>0,'V04 Evidence cost limits missing');
  for(const key of ['setup_ns','full_audit_ns','rebuild_ns']) timing(evidence,key,'evidence_reads');
  const inventory=evidence.inventory;
  if(inventory==null) gap('evidence_reads/inventory');
  else demand(inventory.records===24&&inventory.entries===1536&&inventory.unique_commits===1&&
    inventory.unique_commit_paths===64&&inventory.unique_blobs===8&&
    nonnegative(inventory.referenced_bytes)&&inventory.referenced_bytes>0&&
    nonnegative(inventory.events)&&inventory.events>scale.events,'V04 Evidence fixture inventory mismatch');
  demand(Array.isArray(evidence.samples),'V04 Evidence sample inventory missing');
  const evidenceLanes=['evidence_current','verification_plan','release_snapshot','release_current',
    'mixed_open','mixed_getters','same_cut_refresh','append_refresh','cache_fallback'];
  demand(evidence.samples.every(row=>evidenceLanes.includes(row.lane)),'V04 unknown Evidence lane');
  for(const lane of evidenceLanes) {
    const rows=evidence.samples.filter(row=>row.lane===lane);
    samples(rows,3,`evidence_reads/${lane}`,(row,label)=>{
      timing(row,'wall_ns',label);
      if(evidenceLanes.indexOf(lane)<4) {
        verifyEvidenceRawOutput(row,rawDirectory,label);
      } else {
        snapshot(row.store_work,label);
        if(lane!=='mixed_getters') {
          phases(row.phases,label);
          for(const key of ['evidence_producer_stats','query_producer_stats'])
            if(row.error==null||row[key]!=null) producerStats(row[key],`${label}/${key}`);
        }
        if(lane==='append_refresh') timing(row,'external_append_ns',label);
      }
    });
  }
}

export function verifyReleaseBenchmark(result,fixture,binary,binaryDigest,mode='strict',rawDirectory) {
  demand(['strict','collect'].includes(mode),'unknown benchmark mode');
  demand(typeof rawDirectory==='string'&&isAbsolute(rawDirectory),'V04 requires its actual raw output directory');
  demand(result.status===0&&result.signal==null&&typeof result.stdout==='string',
    'V04 benchmark process failed or has no test output');
  demand(passedNamedLibtest(result.stdout,benchmarkTest),
    'V04 requires exactly its one named test passed, zero failed/ignored/measured');
  const reports=benchmarkReports(result.stdout);
  demand(reports.length===1&&benchmarkReports(result.stdout,'ng003','rf-declaration-probe').length===0,
    'V04 must emit exactly one original JSON benchmark report without an RF declaration probe');
  const report=reports[0];
  demand(report.fatal_error==null,'V04 invalid benchmark fixture');
  demand(report.schema_version===2&&report.mode===mode&&report.fixture?.path===fixture&&report.fixture.work_packages===1000&&
    report.fixture.events===100000&&report.environment?.profile==='release'&&
    report.environment.app_configuration==='test/release'&&report.environment.keelume_binary===binary&&
    report.environment.keelume_binary_digest===`sha256:${binaryDigest}`,'V04 report input/configuration binding mismatch');
  demand(Array.isArray(report.scales)&&report.scales.length===2&&
    report.scales[0].events===10000&&report.scales[1].events===100000,'V04 needs both history scales');
  const failures=[];
  const lanes=[['fresh_cli_active',20],['warm_active_query',50],
    ['external_append_refresh',20],['compiled_hook',1000],
    ['durable_mutation_readable',20],['checkpoint_events',1],['checkpoint_bytes',1]];
  for(const scale of report.scales) {
    demand(scale.fixture_valid===true&&scale.active_attempt===true,'V04 invalid scale fixture');
    if(scale.failure!=null) {
      demand(scale.failure.kind==='operation'&&typeof scale.failure.stage==='string'&&scale.failure.stage.length>0&&
        typeof scale.failure.cause==='string'&&scale.failure.cause.length>0,'V04 malformed operation failure');
      failures.push(`${scale.events}/${scale.failure.stage}: ${scale.failure.cause}`);
    }
    demand(Array.isArray(scale.gaps)&&scale.gaps.every(x=>typeof x==='string'&&x.length>0),'V04 missing measurement gap inventory');
    failures.push(...scale.gaps.map(reason=>`${scale.events}: ${reason}`));
    verifyBenchmarkCosts(scale,mode,failures,rawDirectory);
    for(const [name,count] of lanes) {
      const metric=scale.metrics?.[name],label=`${scale.events}/${name}`;
      demand(metric&&['measured','unavailable'].includes(metric.status),'V04 missing metric: '+label);
      if(metric.status==='unavailable') {
        demand(typeof metric.reason==='string'&&metric.reason.length>0,'V04 unavailable metric needs reason');
        failures.push(`${label}: ${metric.reason}`);continue;
      }
      const expected=mode==='collect'&&!name.startsWith('checkpoint_')?3:count;
      demand(Array.isArray(metric.samples_ns)&&metric.samples_ns.length===expected&&
        metric.samples_ns.every(n=>Number.isSafeInteger(n)&&n>=0)&&Array.isArray(metric.errors),
        'V04 invalid/nonzero sample inventory: '+label);
      const sorted=[...metric.samples_ns].sort((a,b)=>a-b);
      const percentile=p=>sorted[Math.ceil(sorted.length*p/100)-1];
      demand(metric.max_ns===sorted.at(-1)&&metric.p50_ns===percentile(50)&&
        metric.p95_ns===(mode==='strict'?percentile(95):null),'V04 raw-sample summary mismatch: '+label);
      demand(metric.errors.every(e=>Number.isInteger(e.index)&&e.index>=0&&e.index<expected&&
        typeof e.cause==='string'&&e.cause.length>0)&&new Set(metric.errors.map(e=>e.index)).size===metric.errors.length,
        'V04 malformed failure samples: '+label);
      if(metric.errors.length) failures.push(`${label}: ${metric.errors.length} failed samples`);
      if(name.startsWith('checkpoint_')&&!metric.errors.length) {
        const {before,after}=metric.boundary??{};
        const validPoint=p=>p&&['sequence','checkpoint_sequence','journal_events','journal_bytes']
          .every(k=>Number.isSafeInteger(p[k])&&p[k]>=0)&&
          p.sequence===p.checkpoint_sequence+p.journal_events;
        demand(validPoint(before)&&validPoint(after)&&before.journal_events<1024&&
          before.journal_bytes<4194304&&after.sequence===before.sequence+1&&
          after.checkpoint_sequence===after.sequence&&after.journal_events===0&&after.journal_bytes===0,
          'V04 missing real checkpoint rollover: '+label);
        demand(name==='checkpoint_events'?before.journal_events===1023:
          before.journal_bytes===4194303&&before.journal_events<1023,
          'V04 wrong checkpoint trigger: '+label);
      }
    }
    const capsule=scale.metrics.capsule_bytes;
    demand(capsule===null||Number.isSafeInteger(capsule)&&capsule>0,'V04 invalid capsule size');
    if(capsule===null) failures.push(`${scale.events}: missing capsule size`);
  }
  return {test:benchmarkTest,passed:1,failed:0,ignored:0,report,failures,
    accepted:mode==='strict'&&failures.length===0,diagnostic_only:mode==='collect'};
}

// This verifier checks execution completeness, never RF superiority or WorkPackage
// acceptance. NG's retired historical work is not an equivalent RF workload.
export function verifyNG003Benchmark(result,binary,binaryDigest,mode='strict') {
  demand(['strict','collect'].includes(mode),'unknown NG003 benchmark mode');
  demand(result.status===0&&result.signal==null&&typeof result.stdout==='string',
    'NG003 benchmark process failed or has no test output');
  demand(passedNamedLibtest(result.stdout,ng003BenchmarkTest),
    'NG003 requires its exact release test passed, zero failed/ignored/measured');
  const reports=benchmarkReports(result.stdout,'ng003');
  demand(reports.length===1&&benchmarkReports(result.stdout,'rf').length===0&&
    benchmarkReports(result.stdout,'ng003','review-scale').length===0&&
    benchmarkReports(result.stdout,'ng003','rf-declaration-probe').length===0,
    'NG003 requires one original NG report, not the RF report or mixed suites');
  const report=reports[0];
  demand(report.fatal_error==null&&report.mode===mode&&
    report.fixture?.kind==='ng003-public-owners-v1'&&report.environment?.profile==='release'&&
    report.environment.app_configuration==='test/release'&&report.environment.keelume_binary===binary&&
    report.environment.keelume_binary_digest===`sha256:${binaryDigest}`,
    'NG003 report fixture/configuration/binary binding differs');
  const text=value=>typeof value==='string'&&value.trim().length>0;
  const natural=value=>Number.isSafeInteger(value)&&value>=0;
  demand(text(report.environment.setup)&&text(report.environment.cold_definition),
    'NG003 must disclose its real setup and acquisition boundary');
  demand(Array.isArray(report.scales)&&report.scales.length===3,
    'NG003 requires three actual workload scales');
  const failures=[],unknownWork=[];
  let previousEvents=0;
  for(const [index,scale] of report.scales.entries()) {
    demand(scale.scale_id===['small','medium','large'][index]&&scale.fixture_valid===true&&
      natural(scale.initial_events)&&scale.initial_events>previousEvents&&
      natural(scale.work_packages)&&scale.work_packages>0&&natural(scale.ledger_bytes)&&scale.ledger_bytes>0&&
      natural(scale.setup_ns),'NG003 invalid or non-increasing actual fixture scale');
    previousEvents=scale.initial_events;
    const stateSizes=scale.owner_state_bytes;
    demand(stateSizes&&JSON.stringify(Object.keys(stateSizes).sort())===
      JSON.stringify(['bootstrap','planning','review','work_package']),
      'NG003 requires the four same-cut owner payload sizes');
    for(const [owner,size] of Object.entries(stateSizes)) {
      demand(size===null||natural(size)&&size>0,
        'NG003 owner payload bytes must be observed positive bytes or null');
      if(size===null)unknownWork.push(`${scale.scale_id}/owner_state_bytes/${owner}`);
    }
    demand(Array.isArray(scale.gaps)&&scale.gaps.every(text)&&
      Array.isArray(scale.limitations)&&scale.limitations.length>0&&scale.limitations.every(text),
      'NG003 must retain measurement gaps and comparability limits');
    failures.push(...scale.gaps.map(reason=>`${scale.scale_id}: ${reason}`));
    demand(Array.isArray(scale.setup_operations)&&scale.setup_operations.length>0,
      'NG003 requires named public setup operation observations');
    const setupKinds=new Set();
    let setupEnd=0;
    for(const operation of scale.setup_operations) {
      demand(operation&&['plan_approve','plan_select','work_package_approve'].includes(operation.operation)&&
        natural(operation.started_ns)&&natural(operation.finished_ns)&&natural(operation.duration_ns)&&
        operation.started_ns>=setupEnd&&operation.finished_ns>=operation.started_ns&&
        operation.finished_ns<=scale.setup_ns&&operation.duration_ns===operation.finished_ns-operation.started_ns&&
        ['passed','failed'].includes(operation.status)&&
        (operation.output_bytes===null||natural(operation.output_bytes)),
        'NG003 setup observation has invalid operation, bounds or result');
      setupEnd=operation.finished_ns;setupKinds.add(operation.operation);
      if(operation.status==='failed') {
        demand(text(operation.cause),'NG003 failed setup observation requires its actual cause');
        failures.push(`${scale.scale_id}/setup/${operation.operation}: ${operation.cause}`);
      } else demand(operation.cause==null,'NG003 successful setup observation cannot retain a failure cause');
    }
    demand(setupKinds.has('plan_approve')&&setupKinds.has('plan_select'),
      'NG003 setup must observe actual public Plan approval and selection');
    demand(scale.metrics&&JSON.stringify(Object.keys(scale.metrics).sort())===
      JSON.stringify([...ng003Lanes].sort()),'NG003 public lane inventory differs');
    for(const name of ng003Lanes) {
      const metric=scale.metrics[name],label=`${scale.scale_id}/${name}`;
      demand(metric&&['measured','unavailable'].includes(metric.status),'NG003 missing metric: '+label);
      if(metric.status==='unavailable') {
        demand(text(metric.reason),'NG003 unavailable metric needs a reason: '+label);
        failures.push(`${label}: ${metric.reason}`);continue;
      }
      const count=mode==='strict'?20:3;
      demand(Array.isArray(metric.samples_ns)&&metric.samples_ns.length===count&&
        metric.samples_ns.every(natural)&&Array.isArray(metric.errors),
        'NG003 requires all actual timing samples: '+label);
      const sorted=[...metric.samples_ns].sort((a,b)=>a-b);
      const percentile=p=>sorted[Math.ceil(count*p/100)-1];
      demand(metric.p50_ns===percentile(50)&&metric.max_ns===sorted.at(-1)&&
        metric.p95_ns===(mode==='strict'?percentile(95):null),
        'NG003 raw-sample summary differs: '+label);
      demand(metric.errors.every(row=>Number.isInteger(row.index)&&row.index>=0&&row.index<count&&text(row.cause))&&
        new Set(metric.errors.map(row=>row.index)).size===metric.errors.length,
        'NG003 invalid failed-sample inventory: '+label);
      if(metric.errors.length)failures.push(`${label}: ${metric.errors.length} failed samples`);
      demand(Array.isArray(metric.output_bytes)&&metric.output_bytes.length===count&&
        metric.output_bytes.every(value=>value===null||natural(value)),
        'NG003 output size must be observed or explicit unknown: '+label);
      for(const key of ['source_acquisitions','replayed_events','root_calculations',
        'canonical_bytes','git_starts','written_bytes','fsyncs']) {
        const values=metric.work?.[key];
        demand(values===null||Array.isArray(values)&&values.length===count&&values.every(natural),
          'NG003 work must be measured per sample or null: '+label+'/'+key);
        if(values===null)unknownWork.push(`${label}/${key}`);
      }
    }
  }
  return {test:ng003BenchmarkTest,passed:1,failed:0,ignored:0,report,failures,
    unknown_work:unknownWork,measurements_complete:mode==='strict'&&failures.length===0,
    diagnostic_only:mode==='collect',performance_comparison:'not_evaluated',work_package_acceptance:false};
}

// One bounded diagnostic contract; neither RF's schema nor NG's three-scale
// measurements contract is widened by this observation-completeness check.
export function verifyNG003ReviewScale(result,binary,binaryDigest,directory) {
  const require=(condition,message)=>demand(condition,'NG003 review-scale: '+message);
  const same=isDeepStrictEqual,natural=value=>Number.isSafeInteger(value)&&value>=0;
  const positive=value=>natural(value)&&value>0,text=value=>typeof value==='string'&&value.trim().length>0;
  require(result.status===0&&result.signal==null&&typeof result.stdout==='string','process did not complete');
  require(passedNamedLibtest(result.stdout,ng003BenchmarkTest),'exact release test did not pass');
  const reports=benchmarkReports(result.stdout,'ng003','review-scale');
  require(reports.length===1&&benchmarkReports(result.stdout,'rf').length===0&&
    benchmarkReports(result.stdout,'ng003').length===0&&
    benchmarkReports(result.stdout,'ng003','rf-declaration-probe').length===0,'one unmixed review-scale report required');
  const report=reports[0],w=report.witness;
  require(report.fatal_error===null&&report.mode==='collect'&&report.diagnostic_only===true&&
    report.work_package_acceptance===false&&report.performance_comparison==='not_evaluated','diagnostic boundary differs');
  require(same(report.fixture,{kind:'ng003-review-scale-v1',plan_work_packages:4,retained_tracks:4,
    chunk_schedule:[32,480,32],skippable_chunk:'B',generated_event_limit:544}),'bounded fixture differs');
  require(report.environment?.profile==='release'&&report.environment.app_configuration==='test/release'&&
    report.environment.keelume_binary===binary&&report.environment.keelume_binary_digest===`sha256:${binaryDigest}`&&
    ['setup','cold_definition','readable_boundary','comparability','os','arch'].every(key=>text(report.environment[key])),
    'binary/configuration or declared observation boundary differs');
  require(w?.schema_version===1&&w.kind==='ng003-generated-review-scale'&&w.completed===true&&
    w.stage==='complete'&&w.fatal_error===null&&w.diagnostic_only===true&&w.work_package_acceptance===false&&
    w.large_generator_ready===false&&w.generated_event_limit===544&&same(w.chunk_schedule,[32,480,32])&&
    w.natural_rollover_required===true&&w.rollover_requirement_met===true,'incomplete or broadened witness');
  require(w.distribution?.current_plan_work_packages===4&&w.distribution.retained_work_package_tracks===4&&
    w.distribution.event_route==='work_package_review_correct'&&w.distribution.old_selected_plans===0&&
    w.distribution.old_draft_tracks===0,'T/M or route differs');
  require(Array.isArray(w.limitations)&&w.limitations.length>0&&w.limitations.every(text),'limitations missing');
  require(typeof directory==='string'&&isAbsolute(directory),'actual output directory required');
  const root=realpathSync(directory);
  const original=(path,name)=>{
    require(path===join(root,name)&&lstatSync(path).isFile()&&realpathSync(path)===path,
      'original must be a regular resolved flat file: '+name);
    return readFileSync(path);
  };
  const jsonl=(path,name)=>{
    const bytes=original(path,name),value=bytes.toString('utf8');
    require(value.endsWith('\n')&&Buffer.from(value).equals(bytes),'original is not complete UTF-8 JSONL: '+name);
    const lines=value.slice(0,-1).split('\n');
    require(lines.length>0&&lines.every(text),'empty JSONL original: '+name);
    return {bytes:bytes.length,rows:lines.map(line=>JSON.parse(line))};
  };
  require(same(JSON.parse(original(join(root,'ng003-generated-review-scale.json'),
    'ng003-generated-review-scale.json').toString('utf8')),w),'final original differs from emitted witness');
  require(Array.isArray(w.observations)&&Array.isArray(w.chunks),'boundary observations missing');
  const recorded=jsonl(w.observation_journal,'ng003-review-scale-observations.jsonl').rows;
  require(recorded.every(row=>['observations','chunks'].includes(row.kind))&&
    same(recorded.filter(row=>row.kind==='observations').map(row=>row.observation),w.observations)&&
    same(recorded.filter(row=>row.kind==='chunks').map(row=>row.observation),w.chunks),
    'append-only observations differ from final arrays');
  require(w.observations.every(row=>text(row.phase)&&text(row.kind)&&row.error==null)&&
    new Set(w.observations.map(row=>row.phase)).size===w.observations.length,'duplicate or failed observations');
  const observation=(phase,kind)=>{
    const row=w.observations.find(row=>row.phase===phase);
    require(row?.kind===kind&&natural(row.wall_ns),'missing observation: '+phase);
    return row;
  };
  const cut=value=>{
    require(value&&text(value.generation_id)&&positive(value.last_sequence)&&text(value.last_digest)&&
      positive(value.byte_boundary),'invalid actual cut');
    require(value.generation_id===w.seed_cut.generation_id,'generation changed');
  };
  const coverage=(value,point)=>require(value&&['generation_id','last_sequence','last_digest','byte_boundary']
    .every(key=>same(value[key],point[key]))&&text(value.source_inputs_digest),'locator coverage differs');
  const shape=value=>require(value?.work_package_tracks===4&&same(Object.keys(value.owner_payload_bytes??{}).sort(),
    ['Bootstrap','Planning','Review','WorkPackage'])&&Object.values(value.owner_payload_bytes).every(positive),
    'four-owner payload or retained-track observation missing');
  const position=value=>{
    require(value&&typeof value.used_previous_base==='boolean'&&typeof value.rollover_due==='boolean',
      'position flags missing');
    cut(value.cut);shape(value.current_shape);
    require(natural(value.tail_events)&&natural(value.tail_bytes)&&natural(value.uncovered_bytes)&&
      value.uncovered_bytes===value.cut.byte_boundary-value.locator_coverage?.byte_boundary,'position byte accounting differs');
    const anchor=value.base_anchor;
    require(value.pointer===null?anchor===null:same(anchor,
      value.pointer?.body?.[value.used_previous_base?'previous':'current']?.anchor),'selected base anchor differs');
    require(anchor===null||natural(anchor.sequence)&&natural(anchor.byte_boundary)&&
      (anchor.sequence===0?anchor.event_digest===null:text(anchor.event_digest)),
      'base anchor missing');
    require(value.tail_events===value.cut.last_sequence-(anchor?.sequence??0)&&
      value.tail_bytes===value.cut.byte_boundary-(anchor?.byte_boundary??0),'base/tail accounting differs');
  };
  const stored=(phase,point)=>{
    const row=observation(phase,'stored_event_artifact_exact_and_read_after'),event=row.receipt?.event;
    require(row.four_owner_states_compared===true&&positive(row.event_bytes)&&row.artifact_bytes===0&&
      event?.generation_id===point.generation_id&&event.sequence===point.last_sequence&&
      event.event_digest===point.last_digest&&text(event.operation_id)&&text(row.receipt.result_root),
      'stored event/receipt/read-after mismatch: '+phase);
    return row;
  };
  const exact=(phase,receipt)=>{
    const row=observation(phase,'public_review_correct');
    require(row.error===null&&row.output?.commit==='committed'&&same(row.output.receipt,receipt)&&
      same(row.output.publication,{status:'historical'}),'original Exact receipt differs: '+phase);
  };
  cut(w.seed_cut);shape(w.seed_shape);
  require(w.setup_ledger_bytes===w.seed_cut.byte_boundary&&w.setup_events_by_action&&
    Object.values(w.setup_events_by_action).every(natural)&&
    Object.values(w.setup_events_by_action).reduce((a,b)=>a+b,0)===w.seed_cut.last_sequence,'setup event accounting differs');
  const names=w.chunks.map(row=>row.chunk);
  require(same(names,['A','B','C'])||same(names,['A','C']),'fixed chunk schedule differs');
  const boundaries=new Map();
  let previous=w.seed_cut,generated=0,generatedBytes=0,publicBytes=0,rollovers=0;
  for(const chunk of w.chunks) {
    const name=chunk.chunk,count=name==='B'?480:32;
    require(name!=='B'||rollovers===0,'B must be skipped after rollover');
    require(name!=='C'||rollovers>0,'C requires an already observed normal rollover');
    require(chunk.generated_events===count&&positive(chunk.generated_event_bytes)&&chunk.generated_artifact_bytes===0&&
      same(chunk.generated_work_package_ids,[])&&chunk.generated_single_work_package_id==='T0000'&&chunk.bridge_work_package_id==='T0000'&&
      chunk.generated_original_exact_after_bridge===true&&
      chunk.generated_original_exact_scope==='last generated request in this chunk'&&
      chunk.all_historical_prefix_reads_ruled_out===false,'chunk scope differs: '+name);
    const {before,pending,after_bridge:after}=chunk;
    for(const value of [before,pending,after])position(value);
    require(same(before.cut,previous)&&before.uncovered_bytes===0,'chunk is not contiguous');
    coverage(before.locator_coverage,before.cut);coverage(after.locator_coverage,after.cut);
    require(same(pending.locator_coverage,before.locator_coverage)&&same(pending.pointer,before.pointer)&&
      pending.cut.last_sequence===before.cut.last_sequence+count&&
      pending.cut.byte_boundary===before.cut.byte_boundary+chunk.generated_event_bytes&&
      pending.uncovered_bytes===chunk.generated_event_bytes,'generated range/locator changed');
    const write=observation(name+'_generated_write','fixture_raw_write');
    require(write.generated_events===count&&write.event_bytes===chunk.generated_event_bytes&&write.artifact_bytes===0&&
      write.per_event_app_transaction===false&&write.crash_guarantee===false&&
      ['production_preparation_wall_ns','original_request_persist_wall_ns','raw_write_wall_ns'].every(key=>natural(write[key])),
      'raw setup cost or effect boundary differs');
    for(const edge of ['generated','bridge','exact']) {
      const row=observation(`${name}_${edge}_owners`,'full_owner_boundary_comparison');
      require(row.owners===4&&positive(row.expected_owner_payload_bytes)&&
        row.expected_owner_payload_bytes===row.actual_owner_payload_bytes,'full owner comparison missing');
    }
    const generatedCheck=stored(name+'_generated_check',pending.cut),bridgeCheck=stored(name+'_bridge_check',after.cut);
    require(generatedCheck.event_bytes<=chunk.generated_event_bytes&&after.cut.last_sequence===pending.cut.last_sequence+1&&
      after.cut.byte_boundary===pending.cut.byte_boundary+bridgeCheck.event_bytes&&after.uncovered_bytes===0,
      'bridge event accounting differs');
    const bridge=observation(name+'_bridge','public_review_correct');
    require(bridge.error===null&&bridge.output?.commit==='committed'&&same(bridge.output.receipt,bridgeCheck.receipt)&&
      positive(bridge.readable_output_bytes)&&bridge.read_after_and_pretty_serialization_included===true&&
      bridge.work?.replay?.full_authority_scans===0,'public readable bridge boundary differs');
    exact(name+'_generated_exact_retry',generatedCheck.receipt);
    require(chunk.normal_rollover_exercised===pending.rollover_due,'normal rollover observation differs');
    if(pending.rollover_due) {
      require(!same(after.pointer,pending.pointer)&&after.base_anchor?.sequence===pending.cut.last_sequence&&
        after.base_anchor.event_digest===pending.cut.last_digest&&after.base_anchor.byte_boundary===pending.cut.byte_boundary&&
        after.tail_events===1&&after.tail_bytes===bridgeCheck.event_bytes&&after.rollover_due===false,
        'due bridge did not publish the exact pre-append normal base');
      rollovers++;
    } else require(same(after.pointer,pending.pointer),'non-due bridge replaced the base');
    generated+=count;generatedBytes+=chunk.generated_event_bytes;publicBytes+=bridgeCheck.event_bytes;
    previous=after.cut;boundaries.set(name,{generated:generatedCheck,bridge:bridgeCheck});
  }
  require(rollovers>0&&w.normal_rollover_count===rollovers&&generated<=544&&same(w.final_cut,previous)&&
    same(w.sample_cut,w.final_cut),'history endpoint or rollover count differs');
  position(w.final_position);
  require(same(w.final_position.cut,w.final_cut)&&w.final_position.uncovered_bytes===0,'final position differs');
  coverage(w.final_position.locator_coverage,w.final_cut);
  for(const [edge,name] of [['earliest','A'],['latest','C']]) {
    const receipt=boundaries.get(name).bridge.receipt;
    exact(`review_${edge}_exact_retry`,receipt);
    const row=observation(`review_${edge}_exact_unchanged`,'historical_exact_without_new_event');
    require(same(row.receipt,receipt)&&row.four_owner_states_compared===true&&
      row.fixed_review_invariants_unchanged===true,'extreme Exact changed history owners');
  }
  const k=w.chunks.length;
  for(const [key,value] of Object.entries({generated_events:generated,generated_event_bytes:generatedBytes,
    generated_artifact_bytes:0,public_new_work_package_events:k,public_event_bytes:publicBytes,public_artifact_bytes:0,
    public_save_calls_started:0,public_review_calls_started:2*k+2,public_exact_retries:k+2,
    preview_calls:generated+k,full_owner_comparisons:3*k+2}))
    require(w.actual?.[key]===value,'actual counter differs: '+key);
  require(natural(w.actual.production_preparation_wall_ns)&&
    w.final_cut.last_sequence===w.seed_cut.last_sequence+generated+k&&
    w.final_cut.byte_boundary===w.seed_cut.byte_boundary+generatedBytes+publicBytes,'history cost/accounting differs');
  require(natural(w.complete_setup_wall_ns)&&natural(w.total_fixture_wall_ns)&&
    w.total_fixture_wall_ns>=w.complete_setup_wall_ns&&
    [w.public_seed_setup_wall_ns,w.review_seed?.wall_ns,w.public_template_preparation_wall_ns]
      .every(value=>natural(value)&&value<=w.complete_setup_wall_ns),'complete setup cost missing');
  require(Array.isArray(w.setup_operations)&&w.setup_operations.length>0,'public setup observations missing');
  for(const row of w.setup_operations) {
    require(['plan_approve','plan_select','work_package_approve','setup_request_journal'].includes(row.operation)&&
      ['started_ns','finished_ns','duration_ns'].every(key=>natural(row[key]))&&
      row.finished_ns>=row.started_ns&&row.duration_ns===row.finished_ns-row.started_ns&&
      row.finished_ns<=w.complete_setup_wall_ns,'setup timing/operation differs');
    if(row.operation==='setup_request_journal')require(positive(row.journal_bytes)&&positive(row.request_bytes),'setup journal costs missing');
    else require(row.status==='passed'&&row.cause==null&&(row.output_bytes===null||natural(row.output_bytes)),
      'public setup did not complete');
  }
  require(['plan_approve','plan_select'].every(kind=>w.setup_operations.some(row=>row.operation===kind)),
    'public Plan approval/selection not observed');
  const setup=jsonl(w.review_setup_request_journal,'ng003-generated-review-scale-setup.jsonl');
  require(setup.rows.every(row=>row.schema_version===1&&row.kind==='fixture-public-request'&&
    row.family==='work_package'&&text(row.action)&&text(row.request_json)),'setup original shape differs');
  const setupRequests=setup.rows.map(row=>({...row,input:JSON.parse(row.request_json)}));
  const seedSaves=setupRequests.filter(row=>row.action==='save'&&row.input.candidate?.work_package_id==='T0003');
  require(seedSaves.length===1,'one original Draft seed save required for Exact samples');
  const setupCosts=w.setup_operations.filter(row=>row.operation==='setup_request_journal');
  require(w.setup_journal_cost?.records===setup.rows.length&&setupCosts.length===setup.rows.length&&
    w.setup_journal_cost.bytes===setup.bytes&&setupCosts.reduce((a,row)=>a+row.journal_bytes,0)===setup.bytes&&
    w.setup_journal_cost.wall_ns===setupCosts.reduce((a,row)=>a+row.duration_ns,0)&&text(w.setup_journal_cost.scope),
    'setup original totals differ');
  require(Array.isArray(w.request_journals)&&w.request_journals.length===k+1&&
    w.request_journal?.layout==='flat-per-chunk-jsonl'&&natural(w.request_journal.wall_ns)&&
    text(w.request_journal.retention),'flat original inventory missing');
  let records=0,bytes=0;
  const originals=new Map(),bridges=new Map();
  for(const [index,name] of [...names,'samples'].entries()) {
    const metadata=w.request_journals[index];
    const journal=jsonl(metadata.path,`ng003-generated-review-scale-${name}-requests.jsonl`);
    require(metadata.records===journal.rows.length&&metadata.bytes===journal.bytes,'original file totals differ');
    records+=metadata.records;bytes+=metadata.bytes;
    require(journal.rows.every(row=>row.schema_version===1&&text(row.stage)&&text(row.request_json)),
      'request original shape differs');
    if(name==='samples') {
      require(journal.rows.length===30,'ten lanes require thirty original requests');
      for(const [i,row] of journal.rows.entries()) {
        const lane=ng003Lanes[Math.floor(i/3)],input=JSON.parse(row.request_json);
        require(row.stage==='sample_'+lane&&input&&typeof input==='object','sample original lane differs');
        if(['work_package_save_exact','operation_exact'].includes(lane))
          require(row.request_json===seedSaves[0].request_json,'Exact sample does not use seed original bytes');
        if(['review_record_readable','review_correct_readable'].includes(lane))
          require(input.slot==='decomposition_primary'&&input.candidate_ref?.work_package_id===`T000${i%3}`,
            'final review samples changed history slot/candidate');
      }
      continue;
    }
    const count=name==='B'?480:32;
    require(journal.rows.length===count+2+(name==='C'?2:0),'chunk original count differs');
    for(const [i,row] of journal.rows.entries()) {
      const input=JSON.parse(row.request_json);
      require(input.route==='work_package_review_correct'&&input.slot==='verification_primary'&&
        same(input.candidate_ref,{work_package_id:'T0000',revision:2})&&input.generation_id===w.seed_cut.generation_id&&
        text(input.operation_id)&&text(input.previous_result_root),'history original route/candidate differs');
      if(i<count+1) {
        require(row.stage===(i<count?`${name}_generated_write_${i}`:`${name}_bridge`)&&
          !originals.has(input.operation_id),'new history request is duplicated or mis-staged');
        originals.set(input.operation_id,row.request_json);
        if(i===count) {
          require(input.operation_id===boundaries.get(name).bridge.receipt.event.operation_id&&
            input.previous_result_root===boundaries.get(name).generated.receipt.result_root,
            'bridge original does not bind its generated predecessor/receipt');
          bridges.set(name,row.request_json);
        }
        if(i===count-1)require(input.operation_id===boundaries.get(name).generated.receipt.event.operation_id,
          'last generated original does not bind the checked receipt');
      } else {
        const expected=i===count+1?journal.rows[count-1].request_json:bridges.get(i===count+2?'A':'C');
        const stage=i===count+1?`${name}_generated_exact_retry`:`review_${i===count+2?'earliest':'latest'}_exact_retry`;
        require(row.stage===stage&&row.request_json===expected&&originals.get(input.operation_id)===row.request_json,
          'historical retry changed original execution bytes');
      }
    }
  }
  require(originals.size===generated+k&&records===generated+2*k+2+30&&
    w.request_journal.records===records&&w.request_journal.bytes===bytes,'aggregate original totals differ');
  require(same(Object.keys(w.metrics??{}).sort(),[...ng003Lanes].sort())&&
    Array.isArray(w.sample_lanes)&&w.sample_lanes.length===10&&w.sample_events===9,'final lane inventory differs');
  const unknownWork=[];
  previous=w.sample_cut;
  for(const [index,lane] of ng003Lanes.entries()) {
    const row=w.sample_lanes[index],metric=w.metrics[lane];
    const added=['work_package_save_readable','review_record_readable','review_correct_readable'].includes(lane)?3:0;
    cut(row.before);cut(row.after);
    require(row.lane===lane&&same(row.before,previous)&&row.new_events===added&&
      row.after.last_sequence===row.before.last_sequence+added&&
      (added?row.after.byte_boundary>row.before.byte_boundary:same(row.after,row.before)),
      'sample lane cut/event accounting differs: '+lane);
    previous=row.after;
    require(metric?.status==='measured'&&Array.isArray(metric.samples_ns)&&metric.samples_ns.length===3&&
      metric.samples_ns.every(natural)&&same(metric.errors,[])&&Array.isArray(metric.output_bytes)&&
      metric.output_bytes.length===3&&metric.output_bytes.every(positive),'incomplete final samples: '+lane);
    const sorted=[...metric.samples_ns].sort((a,b)=>a-b);
    require(metric.p50_ns===sorted[1]&&metric.max_ns===sorted[2]&&metric.p95_ns===null,
      'collect sample summaries differ: '+lane);
    for(const key of ['source_acquisitions','replayed_events','root_calculations','canonical_bytes','git_starts','written_bytes','fsyncs']) {
      const values=metric.work?.[key];
      require(values===null||Array.isArray(values)&&values.length===3&&values.every(natural),
        'work is neither observed nor explicit unknown: '+lane+'/'+key);
      if(values===null)unknownWork.push(lane+'/'+key);
    }
    if(metric.observed_store_read_bytes!==undefined)
      require(Array.isArray(metric.observed_store_read_bytes)&&metric.observed_store_read_bytes.length===3&&
        metric.observed_store_read_bytes.every(natural),'Store read observations differ');
    else unknownWork.push(lane+'/observed_store_read_bytes');
  }
  require(same(w.post_sample_cut,previous)&&w.post_sample_cut.last_sequence===w.final_cut.last_sequence+9,
    'post-sample endpoint differs');
  return {test:ng003BenchmarkTest,passed:1,failed:0,ignored:0,report,observations_complete:true,
    measurements_complete:false,diagnostic_only:true,performance_comparison:'not_evaluated',
    work_package_acceptance:false,unknown_work:unknownWork,failures:[]};
}

// Product checks and their direct witness must use the same reviewed API policy.
export function pureCoreClippyEnvironment(environment) {
  return {...environment,CLIPPY_CONF_DIR:ROOT};
}

export function verifyNG003RFDeclarationProbe(result,binary,binaryDigest,directory) {
  const require=(condition,message)=>demand(condition,'NG003 RF declaration probe: '+message);
  const same=isDeepStrictEqual,natural=value=>Number.isSafeInteger(value)&&value>=0;
  const positive=value=>natural(value)&&value>0,text=value=>typeof value==='string'&&value.trim().length>0;
  require(result.status===0&&result.signal==null&&typeof result.stdout==='string','process did not complete');
  require(passedNamedLibtest(result.stdout,ng003BenchmarkTest),'exact release test did not pass');
  const reports=benchmarkReports(result.stdout,'ng003','rf-declaration-probe');
  require(reports.length===1&&benchmarkReports(result.stdout,'rf').length===0&&
    benchmarkReports(result.stdout,'ng003').length===0&&benchmarkReports(result.stdout,'ng003','review-scale').length===0,
    'one unmixed probe report required');
  const report=reports[0];
  require(report.completed===true&&report.stage==='complete'&&report.fatal_error===null&&report.mode==='collect'&&
    report.diagnostic_only===true&&report.work_package_acceptance===false&&report.large_generator_ready===false&&
    report.performance_comparison==='not_evaluated','incomplete or broadened diagnostic');
  require(same(report.fixture,{kind:'rf-declaration-t1000-m1-v1',plan_work_packages:1000,retained_tracks:1,
    generated_events:8,public_bridges:1,history_route:'work_package_review_correct',history_work_package:'T-1',
    history_slot:'verification_primary',final_ten_lane_samples:false}),'closed fixture differs');
  require(report.environment?.profile==='release'&&report.environment.app_configuration==='test/release'&&
    report.environment.keelume_binary===binary&&report.environment.keelume_binary_digest===`sha256:${binaryDigest}`&&
    ['os','arch'].every(key=>text(report.environment[key])),'binary/configuration differs');
  require(Array.isArray(report.limitations)&&report.limitations.length>0&&report.limitations.every(text),'limitations missing');
  require(typeof directory==='string'&&isAbsolute(directory),'actual output directory required');
  const root=realpathSync(directory);
  const original=(path,name)=>{
    require(path===join(root,name)&&lstatSync(path).isFile()&&realpathSync(path)===path,
      'original must be a regular resolved flat file: '+name);
    return readFileSync(path);
  };
  const boundJSON=(metadata,name)=>{
    require(metadata&&positive(metadata.bytes)&&/^sha256:[a-f0-9]{64}$/.test(metadata.digest),'missing original binding: '+name);
    const bytes=original(metadata.path,name);
    require(bytes.length===metadata.bytes&&`sha256:${hash(bytes)}`===metadata.digest,'original bytes/digest differ: '+name);
    return JSON.parse(bytes.toString('utf8'));
  };
  const jsonl=(path,name)=>{
    const bytes=original(path,name),value=bytes.toString('utf8');
    require(value.endsWith('\n')&&Buffer.from(value).equals(bytes),'incomplete UTF-8 JSONL: '+name);
    const lines=value.slice(0,-1).split('\n');
    require(lines.length>0&&lines.every(text),'empty JSONL original: '+name);
    return {bytes:bytes.length,rows:lines.map(line=>JSON.parse(line))};
  };
  require(same(JSON.parse(original(join(root,'ng003-rf-declaration-probe-run.json'),
    'ng003-rf-declaration-probe-run.json').toString('utf8')),report),'run original differs from emitted report');
  const plan=boundJSON(report.declaration_original,'ng003-rf-declaration-plan.json');
  const workPackageIds=Array.from({length:1000},(_,i)=>`T-${i+1}`);
  const expectedPlan={schema_version:1,id:'P',project_id:'V01',revision:1,state:'draft',
    goal:'Compile one thousand WorkPackages',observable_success:['The active query contains the scale graph'],
    non_goals:['Do not create WorkPackageSpecs'],constraints:['Use a deterministic chain'],assumptions:['The Store is local'],
    unacceptable_failures:['Do not omit an event'],
    requirements:workPackageIds.map((owner_work_package_id,i)=>({id:`R-${i+1}`,title:`Deliver scale WorkPackage ${i+1}`,kind:'behavior',owner_work_package_id})),
    milestones:[{id:'M-1',title:'First milestone',outcome:'The WorkPackage is execution ready',
      exit_conditions:['WorkPackageSpec is approved'],work_package_ids:workPackageIds}],
    execution_dependencies:workPackageIds.slice(1).map((downstream_work_package_id,i)=>({upstream_work_package_id:workPackageIds[i],downstream_work_package_id,intent:'Scale chain'})),
    selected_frontier:['T-1'],sources:[]};
  const refs=[{kind:'goal'}];
  for(const section of ['observable_success','non_goals','constraints','assumptions','unacceptable_failures'])
    for(const value of expectedPlan[section])refs.push({kind:'text',section,text_digest:`sha256:${hash(JSON.stringify(value))}`});
  for(const requirement of expectedPlan.requirements)refs.push({kind:'requirement',requirement_id:requirement.id});
  refs.push({kind:'milestone_outcome',milestone_id:'M-1'},
    {kind:'milestone_exit',milestone_id:'M-1',text_digest:`sha256:${hash(JSON.stringify('WorkPackageSpec is approved'))}`});
  for(const edge of expectedPlan.execution_dependencies)refs.push({kind:'dependency',upstream_work_package_id:edge.upstream_work_package_id,
    downstream_work_package_id:edge.downstream_work_package_id});
  expectedPlan.responsibility_contract={version:1,definitions:[{id:'fixture-delivery',source_refs:refs,
    owner_work_package_id:'T-1',required_support:{kind:'all_work_packages'}}]};
  require(same(plan,expectedPlan),'RF declaration chain/frontier/requirements/dense source support differs');
  const resource=report.resource_preflight;
  require(resource?.disposition==='attempt-full-output'&&resource.execution_requested===true&&
    resource.available_memory_bytes===null&&resource.peak_memory_bound_bytes===null&&text(resource.scope)&&
    same(resource.counts,{requirements:1000,work_packages:1000,dependency_edges:999,frontier_work_packages:1,
      responsibility_definitions:1,declared_source_refs:refs.length,all_work_packages_support_targets:1000,
      source_ref_support_pairs:refs.length*1000}),'resource disposition/declaration inventory differs');
  require(same(report.mapping?.project_id,{from:'V01',to:'PROJECT'})&&report.mapping.work_package_ids==='unchanged'&&
    report.mapping.declaration_fields==='current Keelume declaration fields unchanged except project_id'&&text(report.mapping.execution),'declaration mapping differs');
  const w=boundJSON(report.witness_original,'ng003-generated-rf-declaration-probe.json');
  require(w.schema_version===1&&w.kind==='ng003-generated-rf-declaration-probe'&&w.completed===true&&
    w.stage==='complete'&&w.fatal_error===null&&w.diagnostic_only===true&&w.work_package_acceptance===false&&
    w.large_generator_ready===false&&w.generated_event_limit===8&&same(w.chunk_schedule,[8])&&
    w.natural_rollover_required===false&&w.rollover_requirement_met===true,'incomplete or broadened witness');
  require(w.distribution?.current_plan_work_packages===1000&&w.distribution.retained_work_package_tracks===1&&
    w.distribution.event_route==='work_package_review_correct'&&w.distribution.old_selected_plans===0&&
    w.distribution.old_draft_tracks===0,'T/M or event route differs');
  require(same(w.rf_declaration_shape,{plan_work_packages:1000,requirements:1000,dependency_edges:999,frontier:['T-1'],
    non_goals:plan.non_goals,responsibility_definitions:1,source_refs:refs.length,
    required_support:{kind:'all_work_packages'},only_project_id_mapped:true}),'observed declaration shape differs');
  require(Array.isArray(w.limitations)&&w.limitations.length>0&&w.limitations.every(text)&&
    w.all_historical_prefix_reads_observed===false&&w.unobserved_canonical_prefix_bytes===null,'unknown work must remain explicit');
  require(['sample_events','sample_lanes','metrics','sample_cut','post_sample_cut'].every(key=>!(key in w)),
    'probe must not claim final ten-lane samples');
  require(Array.isArray(w.observations)&&Array.isArray(w.chunks)&&w.chunks.length===1,'one chunk and observations required');
  const recorded=jsonl(w.observation_journal,'ng003-rf-declaration-probe-observations.jsonl').rows;
  require(recorded.every(row=>['observations','chunks'].includes(row.kind))&&
    same(recorded.filter(row=>row.kind==='observations').map(row=>row.observation),w.observations)&&
    same(recorded.filter(row=>row.kind==='chunks').map(row=>row.observation),w.chunks),'observation originals differ');
  require(w.observations.every(row=>text(row.phase)&&text(row.kind)&&row.error==null)&&
    new Set(w.observations.map(row=>row.phase)).size===w.observations.length,'duplicate or failed observations');
  const observation=(phase,kind)=>{
    const row=w.observations.find(row=>row.phase===phase);
    require(row?.kind===kind&&natural(row.wall_ns),'missing observation: '+phase);return row;
  };
  const cut=value=>require(value&&text(value.generation_id)&&value.generation_id===w.seed_cut.generation_id&&
    positive(value.last_sequence)&&text(value.last_digest)&&positive(value.byte_boundary),'invalid cut');
  const coverage=(value,point)=>require(value&&['generation_id','last_sequence','last_digest','byte_boundary']
    .every(key=>same(value[key],point[key]))&&text(value.source_inputs_digest),'locator coverage differs');
  const shape=value=>require(value?.work_package_tracks===1&&same(Object.keys(value.owner_payload_bytes??{}).sort(),
    ['Bootstrap','Planning','Review','WorkPackage'])&&Object.values(value.owner_payload_bytes).every(positive),'M1/four-owner payload differs');
  const position=value=>{
    require(value&&typeof value.used_previous_base==='boolean'&&typeof value.rollover_due==='boolean','position flags missing');
    cut(value.cut);shape(value.current_shape);
    require(natural(value.tail_events)&&natural(value.tail_bytes)&&natural(value.uncovered_bytes)&&
      value.uncovered_bytes===value.cut.byte_boundary-value.locator_coverage?.byte_boundary,'position byte accounting differs');
    const anchor=value.base_anchor;
    require(value.pointer===null?anchor===null:same(anchor,
      value.pointer?.body?.[value.used_previous_base?'previous':'current']?.anchor),'selected anchor differs');
    require(anchor===null||natural(anchor.sequence)&&natural(anchor.byte_boundary)&&
      (anchor.sequence===0?anchor.event_digest===null:text(anchor.event_digest)),'base anchor missing');
    require(value.tail_events===value.cut.last_sequence-(anchor?.sequence??0)&&
      value.tail_bytes===value.cut.byte_boundary-(anchor?.byte_boundary??0),'base/tail accounting differs');
  };
  cut(w.seed_cut);shape(w.seed_shape);
  require(w.setup_ledger_bytes===w.seed_cut.byte_boundary&&w.setup_events_by_action&&
    Object.values(w.setup_events_by_action).every(natural)&&
    Object.values(w.setup_events_by_action).reduce((a,b)=>a+b,0)===w.seed_cut.last_sequence,'setup event accounting differs');
  const fixed=w.fixed_review_invariants;
  require(same(fixed?.candidate_ref,{work_package_id:'T-1',revision:2})&&fixed.candidate?.state==='frozen'&&
    fixed.reviewer_occupancy?.length===1&&fixed.review_slots?.length===1&&
    fixed.review_slots[0].slot==='verification_primary'&&same(fixed.review_slots[0].open_findings,[]),
    'Frozen WorkPackage/single recorded slot differs');
  const chunk=w.chunks[0],{before,pending,after_bridge:after}=chunk;
  require(chunk.chunk==='A'&&chunk.generated_events===8&&positive(chunk.generated_event_bytes)&&chunk.generated_artifact_bytes===0&&
    same(chunk.generated_work_package_ids,[])&&chunk.generated_single_work_package_id==='T-1'&&chunk.bridge_work_package_id==='T-1'&&
    chunk.generated_original_exact_after_bridge===true&&chunk.generated_original_exact_scope==='last generated request in this chunk'&&
    chunk.all_historical_prefix_reads_ruled_out===false,'closed chunk differs');
  for(const value of [before,pending,after,w.final_position])position(value);
  require(same(before.cut,w.seed_cut)&&before.uncovered_bytes===0,'chunk must start at seed');
  coverage(before.locator_coverage,before.cut);coverage(after.locator_coverage,after.cut);
  require(same(pending.locator_coverage,before.locator_coverage)&&same(pending.pointer,before.pointer)&&
    pending.cut.last_sequence===before.cut.last_sequence+8&&
    pending.cut.byte_boundary===before.cut.byte_boundary+chunk.generated_event_bytes&&
    pending.uncovered_bytes===chunk.generated_event_bytes,'generated range/coverage differs');
  const write=observation('A_generated_write','fixture_raw_write');
  require(write.generated_events===8&&write.event_bytes===chunk.generated_event_bytes&&write.artifact_bytes===0&&
    write.per_event_app_transaction===false&&write.crash_guarantee===false&&
    ['production_preparation_wall_ns','original_request_persist_wall_ns','raw_write_wall_ns'].every(key=>natural(write[key])),
    'raw setup effect/cost boundary differs');
  for(const edge of ['generated','bridge','exact']) {
    const row=observation(`A_${edge}_owners`,'full_owner_boundary_comparison');
    require(row.owners===4&&positive(row.expected_owner_payload_bytes)&&
      row.expected_owner_payload_bytes===row.actual_owner_payload_bytes,'owner comparison missing');
  }
  const stored=(phase,point)=>{
    const row=observation(phase,'stored_event_artifact_exact'),event=row.receipt?.event;
    require(row.public_read_after_included===false&&row.four_owner_states_compared===true&&positive(row.event_bytes)&&
      row.artifact_bytes===0&&event?.generation_id===point.generation_id&&event.sequence===point.last_sequence&&
      event.event_digest===point.last_digest&&text(event.operation_id)&&text(row.receipt.result_root),'stored event/receipt differs');
    return row;
  };
  const generated=stored('A_generated_check',pending.cut),bridged=stored('A_bridge_check',after.cut);
  require(generated.event_bytes<=chunk.generated_event_bytes&&after.cut.last_sequence===pending.cut.last_sequence+1&&
    after.cut.byte_boundary===pending.cut.byte_boundary+bridged.event_bytes&&after.uncovered_bytes===0,'bridge cut differs');
  const bridge=observation('A_bridge','public_review_correct');
  require(bridge.error===null&&bridge.output?.commit==='committed'&&same(bridge.output.receipt,bridged.receipt)&&
    bridge.read_after_and_pretty_serialization_included===true&&bridge.work?.replay?.full_authority_scans===0&&
    same(bridge.read_after_result,{result_root:bridged.receipt.result_root,operation_id:bridged.receipt.event.operation_id}),
    'public read-after bridge differs');
  const raw=bridge.readable_output_original;
  require(raw?.path===join(root,ng003RFReadableName)&&natural(raw.persist_and_digest_wall_ns)&&text(raw.scope),
    'complete readable original missing');
  const actual=rfProbeReadableReference(raw.path);
  require(positive(actual.bytes)&&raw.bytes===actual.bytes&&raw.digest===`sha256:${actual.digest}`&&
    bridge.readable_output_bytes===actual.bytes&&resource.actual_required_output_bytes===actual.bytes,
    'complete readable original bytes/digest differ');
  const exact=(phase,receipt)=>{
    const row=observation(phase,'public_review_correct');
    require(row.error===null&&row.output?.commit==='committed'&&same(row.output.receipt,receipt)&&
      same(row.output.publication,{status:'historical'}),'original Exact differs: '+phase);
  };
  exact('A_generated_exact_retry',generated.receipt);exact('review_earliest_exact_retry',bridged.receipt);
  const unchanged=observation('review_earliest_exact_unchanged','historical_exact_without_new_event');
  require(same(unchanged.receipt,bridged.receipt)&&unchanged.four_owner_states_compared===true&&
    unchanged.fixed_review_invariants_unchanged===true,'historical Exact changed owners');
  require(chunk.normal_rollover_exercised===pending.rollover_due,'rollover observation differs');
  if(pending.rollover_due)require(!same(after.pointer,pending.pointer)&&after.base_anchor?.sequence===pending.cut.last_sequence&&
    after.base_anchor.event_digest===pending.cut.last_digest&&after.base_anchor.byte_boundary===pending.cut.byte_boundary&&
    after.tail_events===1&&after.tail_bytes===bridged.event_bytes&&after.rollover_due===false,'due rollover base differs');
  else require(same(after.pointer,pending.pointer),'non-due bridge replaced base');
  require(w.normal_rollover_count===Number(pending.rollover_due)&&same(w.final_cut,after.cut)&&
    same(w.final_position.cut,w.final_cut)&&w.final_position.uncovered_bytes===0,'final endpoint differs');
  coverage(w.final_position.locator_coverage,w.final_cut);
  for(const [key,value] of Object.entries({generated_events:8,generated_event_bytes:chunk.generated_event_bytes,
    generated_artifact_bytes:0,public_new_work_package_events:1,public_event_bytes:bridged.event_bytes,public_artifact_bytes:0,
    public_save_calls_started:0,public_review_calls_started:3,public_exact_retries:2,preview_calls:9,full_owner_comparisons:4}))
    require(w.actual?.[key]===value,'actual counter differs: '+key);
  require(Array.isArray(w.generated_step_costs)&&w.generated_step_costs.length===8&&
    w.generated_step_costs.every((row,index)=>row.index===index&&natural(row.production_preparation_wall_ns)&&
      positive(row.event_bytes)&&row.artifact_bytes===0)&&
    w.generated_step_costs.reduce((n,row)=>n+row.event_bytes,0)===chunk.generated_event_bytes,
    'eight-step production observation inventory differs');
  require(natural(w.complete_probe_wall_ns)&&natural(w.total_fixture_wall_ns)&&
    w.total_fixture_wall_ns>=w.complete_probe_wall_ns,'complete probe timing missing');
  require(Array.isArray(w.setup_operations)&&['plan_approve','plan_select'].every(kind=>
    w.setup_operations.some(row=>row.operation===kind&&row.status==='passed'&&row.cause==null)),
    'actual public Plan decisions not observed');
  const setup=jsonl(w.review_setup_request_journal,'ng003-generated-rf-declaration-probe-setup.jsonl');
  require(setup.rows.every(row=>row.schema_version===1&&row.kind==='fixture-public-request'&&row.family==='work_package'&&
    text(row.action)&&text(row.request_json)),'setup original shape differs');
  const setupRequests=setup.rows.map(row=>({...row,input:JSON.parse(row.request_json)}));
  for(const action of ['save','freeze','review-record']) {
    const rows=setupRequests.filter(row=>row.action===action);
    require(rows.length===1,'one actual setup '+action+' required');
    if(action==='review-record')require(same(rows[0].input,w.review_seed.request)&&rows[0].input.slot==='verification_primary'&&
      same(rows[0].input.candidate_ref,{work_package_id:'T-1',revision:2})&&text(w.review_seed.receipt?.result_root),'seed review differs');
    else require(rows[0].input.candidate?.work_package_id==='T-1','setup WorkPackage differs');
  }
  require(w.setup_journal_cost?.records===setup.rows.length&&w.setup_journal_cost.bytes===setup.bytes,
    'setup original totals differ');
  require(Array.isArray(w.request_journals)&&w.request_journals.length===1&&w.request_journal?.layout==='flat-per-chunk-jsonl'&&
    natural(w.request_journal.wall_ns)&&text(w.request_journal.retention),'one flat history original required');
  const metadata=w.request_journals[0],journal=jsonl(metadata.path,'ng003-generated-rf-declaration-probe-A-requests.jsonl');
  require(journal.rows.length===11&&metadata.records===11&&metadata.bytes===journal.bytes&&
    w.request_journal.records===11&&w.request_journal.bytes===journal.bytes,'history original totals differ');
  const operations=new Set();
  for(const [index,row] of journal.rows.entries()) {
    require(row.schema_version===1&&text(row.request_json),'history original shape differs');
    const input=JSON.parse(row.request_json);
    require(input.route==='work_package_review_correct'&&input.slot==='verification_primary'&&
      same(input.candidate_ref,{work_package_id:'T-1',revision:2})&&input.generation_id===w.seed_cut.generation_id&&
      text(input.operation_id)&&text(input.previous_result_root),'history route/candidate differs');
    if(index<9) {
      require(row.stage===(index<8?`A_generated_write_${index}`:'A_bridge')&&!operations.has(input.operation_id),
        'new correction duplicated/mis-staged');operations.add(input.operation_id);
      if(index===0)require(input.previous_result_root===w.review_seed.receipt.result_root,'first correction lacks seed predecessor');
      if(index===7)require(input.operation_id===generated.receipt.event.operation_id,'last generated original lacks receipt binding');
      if(index===8)require(input.operation_id===bridged.receipt.event.operation_id&&
        input.previous_result_root===generated.receipt.result_root,'bridge predecessor/receipt differs');
    } else require(row.stage===(index===9?'A_generated_exact_retry':'review_earliest_exact_retry')&&
      row.request_json===journal.rows[index===9?7:8].request_json,'Exact did not use byte-identical original');
  }
  return {test:ng003BenchmarkTest,passed:1,failed:0,ignored:0,report,observations_complete:true,
    measurements_complete:false,diagnostic_only:true,performance_comparison:'not_evaluated',work_package_acceptance:false,
    unknown_work:['complete_historical_prefix_reads','available_memory_at_large_expansion','peak_memory_bound',
      '100k_generated_or_public_transactions','RF_complete_endpoint_equivalence'],failures:[]};
}

const ng003RFHistoryReadableSampling='first-and-target-cuts-v1';
const ng003RFHistoryTimingContract='sample-readable-nonsample-mutation-historical-exact-v1';

function ng003RFDeclaration(workPackageCount) {
  const ids=Array.from({length:workPackageCount},(_,index)=>`T-${index+1}`);
  const expected={schema_version:1,id:'P',project_id:'V01',revision:1,state:'draft',goal:'Compile one thousand WorkPackages',
    observable_success:['The active query contains the scale graph'],non_goals:['Do not create WorkPackageSpecs'],
    constraints:['Use a deterministic chain'],assumptions:['The Store is local'],unacceptable_failures:['Do not omit an event'],
    requirements:ids.map((owner_work_package_id,index)=>({id:`R-${index+1}`,title:`Deliver scale WorkPackage ${index+1}`,kind:'behavior',owner_work_package_id})),
    milestones:[{id:'M-1',title:'First milestone',outcome:'The WorkPackage is execution ready',exit_conditions:['WorkPackageSpec is approved'],work_package_ids:ids}],
    execution_dependencies:ids.slice(1).map((downstream_work_package_id,index)=>({upstream_work_package_id:ids[index],downstream_work_package_id,intent:'Scale chain'})),selected_frontier:['T-1'],sources:[]};
  const refs=[{kind:'goal'}];
  for(const section of ['observable_success','non_goals','constraints','assumptions','unacceptable_failures'])
    for(const value of expected[section])refs.push({kind:'text',section,text_digest:`sha256:${hash(JSON.stringify(value))}`});
  for(const row of expected.requirements)refs.push({kind:'requirement',requirement_id:row.id});
  refs.push({kind:'milestone_outcome',milestone_id:'M-1'},
    {kind:'milestone_exit',milestone_id:'M-1',text_digest:`sha256:${hash(JSON.stringify('WorkPackageSpec is approved'))}`});
  for(const row of expected.execution_dependencies)refs.push({kind:'dependency',upstream_work_package_id:row.upstream_work_package_id,downstream_work_package_id:row.downstream_work_package_id});
  expected.responsibility_contract={version:1,definitions:[{id:'fixture-delivery',source_refs:refs,owner_work_package_id:'T-1',required_support:{kind:'all_work_packages'}}]};
  return expected;
}

// One fixed retained seed feeds first-only and full RF history. This checks
// its public originals/known refusals, not large-history completion.
function verifyNG003RetainedSeed(setup,outcomes,w,declaration,require,smallWitness=false) {
  const same=isDeepStrictEqual,natural=value=>Number.isSafeInteger(value)&&value>=0;
  const order=[
    ['bootstrap','initialize'],['plan','SavePlan'],['plan','Freeze'],['work_package','preparation-context'],
    ['plan','ReviewPacket'],
    ...Array.from({length:4},()=>[['plan','SubmissionPrepare'],['plan','ReviewRecord']]).flat(),
    ['plan','Readiness'],['plan','ApprovalPrepare'],['plan','ApprovalPrepare'],['plan','Approve'],
    ['work_package','preparation-context'],['plan','SelectionPrepare'],['plan','SelectionPrepare'],['plan','Select'],
    ['work_package','preparation-context'],['work_package','save'],['work_package','freeze'],['work_package','review-packet'],
    ['work_package','submission-prepare'],['work_package','review-record'],['work_package','review-packet'],['work_package','submission-prepare'],
  ];
  require(same(setup.rows.map(row=>[row.family,row.action]),order)&&outcomes.rows.length===order.length,
    'retained seed public order differs');
  // The retained constructor deliberately refuses WorkPackage preparation while P is
  // Frozen and while P is Approved but not selected. No mutation may use this
  // exception, and both reads must remain at their exact seed boundaries.
  const expectedSelectionRefusal='AppError { source: Engine, code: "unknown_selection", object: Null, detail: "no current selected Plan occurrence", stage: None, operation: None, cause: None, write_observation: None, committed: None, original: Some(PlanningError { code: UnknownSelection, detail: "no current selected Plan occurrence" }) }';
  require(same(outcomes.rows.flatMap((row,index)=>row.error===null?[]:[index]),[3,17]),
    'expected seed selection refusals missing or extra failure');
  for(const [index,row] of setup.rows.entries()) {
    const outcome=outcomes.rows[index],input=JSON.parse(row.request_json);
    const selectionRefusal=index===3||index===17;
    require(row.schema_version===1&&row.kind==='fixture-public-request'&&outcome.schema_version===1&&outcome.kind==='fixture-public-return'&&
      outcome.family===row.family&&outcome.action===row.action&&
      outcome.error===(selectionRefusal?expectedSelectionRefusal:null)&&
      outcome.request_bytes===Buffer.byteLength(row.request_json)&&outcome.output_bytes===null&&natural(outcome.public_call_wall_ns),'seed request/return pairing differs');
    if(selectionRefusal) {
      const revision=index===3?2:3,previous=setup.rows[index-1],previousInput=JSON.parse(previous.request_json);
      const previousOutcome=outcomes.rows[index-1],next=setup.rows[index+1];
      const nextInput=next?JSON.parse(next.request_json):null;
      require(row.family==='work_package'&&row.action==='preparation-context'&&same(input,{
        protocol:'keelume/1',schema_version:1,generation_id:w.seed_cut.generation_id,project_id:'PROJECT',work_package_id:'T0000'})&&
        outcome.operation_id===null&&outcome.commit===null&&outcome.receipt===null&&outcome.publication===null,
        'seed selection refusal request/effects differ');
      require(previous.family==='plan'&&previous.action===(index===3?'Freeze':'Approve')&&
        previousInput.route===(index===3?'plan_freeze':'plan_approve')&&previousInput.candidate?.id==='P'&&
        previousInput.candidate.revision===revision&&previousInput.candidate.state===(index===3?'frozen':'approved')&&
        previousOutcome.error===null&&previousOutcome.commit==='committed'&&previousOutcome.receipt?.route===previousInput.route&&
        same(previousOutcome.receipt[index===3?'candidate_ref':'target'],{plan_id:'P',revision})&&
        (index===3||same(previousInput.frozen_ref,{plan_id:'P',revision:2})&&previousOutcome.receipt.selection_occurrence_root===null)&&
        next?.family==='plan'&&next.action===(index===3?'ReviewPacket':'SelectionPrepare')&&same(nextInput,{
          protocol:'keelume/1',schema_version:1,generation_id:w.seed_cut.generation_id,project_id:'PROJECT',candidate_ref:{plan_id:'P',revision}})&&
        !setup.rows.slice(0,index).some(row=>row.family==='plan'&&row.action==='Select'),
        'seed selection refusal phase differs');
    }
    if(row.action==='review-record')require(same(input,w.review_seed.request)&&same(outcome.receipt,w.review_seed.receipt),'seed review original/receipt differs');
    if(row.family==='plan'&&row.action==='SavePlan') {
      const restored=structuredClone(input.candidate);restored.project_id='V01';require(same(restored,declaration),'seed Plan differs');
    }
  }
  for(const [family,action] of [['bootstrap','initialize'],['plan','SavePlan'],['plan','Freeze'],['work_package','save'],['work_package','freeze'],['work_package','review-record']])
    require(setup.rows.filter(row=>row.family===family&&row.action===action).length===1,'missing/duplicate seed operation: '+action);
  require(natural(w.public_seed_setup_wall_ns)&&
    w.public_seed_setup_timing_scope==='retained-plan-wire-consumers-no-decision-pretty-v1',
    'retained seed setup timing scope missing');
  const checked=order.filter(([family])=>family==='plan').map(([,action])=>action);
  require(same(w.plan_seed_same_cut_consumer_actions,smallWitness?checked:null),
    'same-cut Plan consumer oracle scope differs');
  require(Array.isArray(w.setup_operations),'retained setup operations missing');
  const decisions=w.setup_operations.filter(row=>['plan_approve','plan_select'].includes(row.operation));
  require(same(decisions.map(row=>row.operation),['plan_approve','plan_select']),
    'retained decision observations missing or duplicated');
  for(const row of decisions)require(row.status==='passed'&&row.cause===null&&row.output_bytes===null&&
    row.output_bytes_scope==='unmeasured-no-decision-pretty-v1'&&
    row.timing_scope==='retained-plan-call-and-journals-no-pretty-v1'&&
    row.consumer_oracle_included===smallWitness&&
    ['started_ns','finished_ns','duration_ns'].every(key=>natural(row[key]))&&
    row.finished_ns>=row.started_ns&&row.duration_ns===row.finished_ns-row.started_ns&&
    row.finished_ns<=w.public_seed_setup_wall_ns,'retained decision null/timing scope differs');
}

export function verifyNG003RFFirstFeedback(result,binary,binaryDigest,directory,smallWitness=false) {
  const require=(ok,message)=>demand(ok,'NG003 RF first feedback: '+message);
  const same=isDeepStrictEqual,natural=value=>Number.isSafeInteger(value)&&value>=0;
  const positive=value=>natural(value)&&value>0,text=value=>typeof value==='string'&&value.length>0;
  const work_packages=smallWitness?4:1000,testName=smallWitness?'compile::v01_benchmark::ng003_task4_rf_first_feedback_small':ng003BenchmarkTest;
  require(typeof smallWitness==='boolean'&&result.status===0&&result.signal==null&&typeof result.stdout==='string','process incomplete');
  require(passedNamedLibtest(result.stdout,testName),'exact release test did not pass');
  const reports=benchmarkReports(result.stdout,'ng003','rf-first-feedback');
  require(reports.length===1&&['public-history','review-scale','rf-declaration-probe','rf-review-history','rf-count-history'].every(workload=>
    benchmarkReports(result.stdout,'ng003',workload).length===0)&&benchmarkReports(result.stdout,'rf').length===0,'mixed/missing report');
  const report=reports[0];
  require(report.completed===true&&report.stage==='first_feedback_complete'&&report.fatal_error===null&&
    report.mode==='collect'&&report.diagnostic_only===true&&report.work_package_acceptance===false&&
    report.performance_comparison==='not_evaluated'&&report.readable_sampling==='first-only-v1'&&
    report.timing_contract===ng003RFHistoryTimingContract,'incomplete/broadened claims');
  require(same(report.fixture,{kind:`rf-first-feedback-t${work_packages}-m1-v1`,plan_work_packages:work_packages,retained_tracks:1,
    generated_events:0,public_corrections:1,mutation_exact_retries:1,history_route:'work_package_review_correct',
    history_work_package:'T-1',history_slot:'verification_primary',sample_events:0}),'closed fixture differs');
  require(report.environment?.profile==='release'&&report.environment.app_configuration==='test/release'&&
    report.environment.keelume_binary===binary&&report.environment.keelume_binary_digest===`sha256:${binaryDigest}`&&
    text(report.environment.os)&&text(report.environment.arch),'environment/binary differs');
  require(isAbsolute(directory),'actual original directory required');
  const root=realpathSync(directory),prefix='ng003-rf-first-feedback';
  const bytes=(path,name)=>{
    require(path===join(root,name)&&lstatSync(path).isFile()&&realpathSync(path)===path,'unresolved/nonflat original: '+name);
    return readFileSync(path);
  };
  const bound=(reference,name)=>{
    require(reference&&positive(reference.bytes)&&/^sha256:[a-f0-9]{64}$/.test(reference.digest),'original binding missing: '+name);
    const raw=bytes(reference.path,name);
    require(raw.length===reference.bytes&&`sha256:${hash(raw)}`===reference.digest,'original changed: '+name);
    return JSON.parse(raw.toString('utf8'));
  };
  const journal=(path,name)=>{
    const raw=bytes(path,name),utf8=raw.toString('utf8');
    require(utf8.endsWith('\n')&&Buffer.from(utf8).equals(raw),'partial/non-UTF8 journal: '+name);
    const rows=utf8.slice(0,-1).split('\n').map(line=>JSON.parse(line));
    require(rows.length>0,'empty journal: '+name);return {rows,bytes:raw.length};
  };
  require(same(JSON.parse(bytes(join(root,`${prefix}-run.json`),`${prefix}-run.json`)),report),'run original differs');
  const declaration=bound(report.declaration_original,`${prefix}-declaration.json`),expected=ng003RFDeclaration(work_packages);
  require(same(declaration,expected),'RF declaration weakened or mapped beyond project_id');
  const refs=expected.responsibility_contract.definitions[0].source_refs;
  const w=bound(report.witness_original,'ng003-generated-rf-first-feedback.json');
  require(w.schema_version===1&&w.kind==='ng003-generated-rf-first-feedback'&&w.completed===true&&
    w.stage==='first_feedback_complete'&&w.fatal_error===null&&w.diagnostic_only===true&&w.work_package_acceptance===false&&
    w.large_generator_ready===false&&w.fixture_retained_for_diagnosis===false&&
    w.stop_after==='first_public_correction_and_original_mutation_exact'&&w.readable_sampling==='first-only-v1'&&
    w.timing_contract===ng003RFHistoryTimingContract&&w.generated_event_limit===0&&same(w.chunk_schedule,[])&&
    w.chunk_bounds===null&&same(w.history_targets,[])&&same(w.target_cuts,[])&&same(w.chunks,[])&&w.sample_events===0&&
    w.natural_rollover_required===false&&w.rollover_requirement_met===true&&w.normal_rollover_count===0&&
    w.all_historical_prefix_reads_observed===false&&w.unobserved_canonical_prefix_bytes===null,
    'witness incomplete or not first-only');
  require([report.limitations,w.limitations].every(rows=>Array.isArray(rows)&&rows.length>0&&rows.every(text)),'limitations missing');
  require(w.distribution?.current_plan_work_packages===work_packages&&w.distribution.retained_work_package_tracks===1&&
    w.distribution.event_route==='work_package_review_correct'&&w.distribution.old_selected_plans===0&&w.distribution.old_draft_tracks===0&&
    same(w.rf_declaration_shape,{plan_work_packages:work_packages,requirements:work_packages,dependency_edges:work_packages-1,frontier:['T-1'],
      non_goals:declaration.non_goals,responsibility_definitions:1,source_refs:refs.length,
      required_support:{kind:'all_work_packages'},only_project_id_mapped:true}),'RF shape differs');
  const phases=['equivalence_0','equivalence_0_cold','equivalence_0_owners','equivalence_0_check','equivalence_0_position',
    'review_earliest_exact_retry','review_earliest_exact_cold','review_earliest_exact_unchanged'];
  require(Array.isArray(w.observations)&&same(w.observations.map(row=>row.phase).sort(),phases.slice().sort())&&
    w.observations.every(row=>row.error==null),'missing/extra/failed first-only observation');
  const recorded=journal(w.observation_journal,`${prefix}-observations.jsonl`).rows;
  require(same(recorded,w.observations.map(observation=>({kind:'observations',observation}))),'observation originals differ');
  const observation=(phase,kind)=>{
    const row=w.observations.find(row=>row.phase===phase);
    require(row?.kind===kind&&natural(row.wall_ns),'missing observation: '+phase);return row;
  };
  const shape=value=>require(value?.work_package_tracks===1&&same(Object.keys(value.owner_payload_bytes??{}).sort(),
    ['Bootstrap','Planning','Review','WorkPackage'])&&Object.values(value.owner_payload_bytes).every(positive),'M/four-owner shape differs');
  const position=value=>{
    const cut=value?.cut,anchor=value?.base_anchor;
    require(cut?.generation_id===w.seed_cut.generation_id&&positive(cut.last_sequence)&&text(cut.last_digest)&&positive(cut.byte_boundary)&&
      typeof value.rollover_due==='boolean'&&typeof value.used_previous_base==='boolean','invalid position');
    shape(value.current_shape);
    require(value.pointer===null?anchor===null:same(anchor,value.pointer?.body?.[value.used_previous_base?'previous':'current']?.anchor),'base selector differs');
    require(natural(value.tail_events)&&natural(value.tail_bytes)&&value.uncovered_bytes===0&&
      value.tail_events===cut.last_sequence-(anchor?.sequence??0)&&value.tail_bytes===cut.byte_boundary-(anchor?.byte_boundary??0)&&
      ['generation_id','last_sequence','last_digest','byte_boundary'].every(key=>same(value.locator_coverage?.[key],cut[key]))&&
      text(value.locator_coverage.source_inputs_digest),'tail/coverage differs');
  };
  shape(w.seed_shape);position(w.first_correction?.position);position(w.final_position);
  const cut=w.first_correction.cut,firstPosition=w.observations.find(row=>row.phase==='equivalence_0_position');
  require(w.first_correction.stage==='first_legal_public_correction_complete'&&same(cut,w.first_correction.position.cut)&&
    same(firstPosition.before?.cut,w.seed_cut)&&same(firstPosition.after,w.first_correction.position)&&
    cut.last_sequence===w.seed_cut.last_sequence+1&&positive(w.first_correction.event_bytes)&&
    cut.byte_boundary===w.seed_cut.byte_boundary+w.first_correction.event_bytes&&same(w.final_cut,cut)&&
    same(w.final_position.cut,cut),'first/final cut accounting differs');
  for(const key of ['pointer','base_anchor','tail_events','tail_bytes','locator_coverage'])
    require(same(w.first_correction.position[key],w.final_position[key]),'Exact changed position: '+key);
  const owner=observation('equivalence_0_owners','full_owner_boundary_comparison');
  require(owner.owners===4&&positive(owner.expected_owner_payload_bytes)&&
    owner.expected_owner_payload_bytes===owner.actual_owner_payload_bytes,'full owner comparison missing');
  for(const phase of ['equivalence_0_cold','review_earliest_exact_cold'])observation(phase,'fresh_app_acquisition');
  const stored=observation('equivalence_0_check','stored_event_artifact_exact'),receipt=stored.receipt;
  require(stored.four_owner_states_compared===true&&stored.public_read_after_included===false&&
    stored.event_bytes===w.first_correction.event_bytes&&stored.artifact_bytes===0,'stored event differs');
  const first=observation('equivalence_0','public_review_correct'),exact=observation('review_earliest_exact_retry','public_review_correct');
  verifyNG003RFMutation(first,'equivalence_0',receipt,cut,root,true);
  verifyNG003RFMutation(exact,'review_earliest_exact_retry',receipt,null,root,true);
  const unchanged=observation('review_earliest_exact_unchanged','historical_exact_without_new_event');
  require(same(unchanged.receipt,receipt)&&unchanged.four_owner_states_compared===true&&
    unchanged.fixed_review_invariants_unchanged===true,'Exact changed owners/invariants');
  require(w.first_correction.readable_output_bytes===first.readable_output_bytes&&w.first_correction.wall_ns===first.wall_ns,
    'first readable observation differs');
  for(const [key,value] of Object.entries({generated_events:0,generated_event_bytes:0,generated_artifact_bytes:0,
    public_new_work_package_events:1,public_event_bytes:stored.event_bytes,public_artifact_bytes:0,public_save_calls_started:0,
    public_review_calls_started:2,public_exact_retries:1,preview_calls:1,full_owner_comparisons:2}))
    require(w.actual?.[key]===value,'actual counter differs: '+key);
  require(same(bound(w.first_feedback,`${prefix}-first.json`),w.first_correction),'first feedback differs');
  require(w.request_journal?.layout==='flat-per-chunk-jsonl'&&w.request_journals?.length===1,'journal layout differs');
  const meta=w.request_journals[0],requests=journal(meta.path,'ng003-generated-rf-first-feedback-first-requests.jsonl');
  require(requests.rows.length===2&&meta.records===2&&w.request_journal.records===2&&meta.bytes===requests.bytes&&
    w.request_journal.bytes===requests.bytes,'request accounting differs');
  for(const [index,stage] of ['equivalence_0','review_earliest_exact_retry'].entries())
    require(requests.rows[index].schema_version===1&&requests.rows[index].stage===stage&&text(requests.rows[index].request_json),'missing original: '+stage);
  require(requests.rows[0].request_json===requests.rows[1].request_json,'Exact original bytes changed');
  const original=JSON.parse(requests.rows[0].request_json),candidate={work_package_id:'T-1',revision:2};
  require(original.protocol==='keelume/1'&&original.schema_version===1&&original.project_id==='PROJECT'&&
    original.generation_id===cut.generation_id&&original.route==='work_package_review_correct'&&same(original.candidate_ref,candidate)&&
    original.slot==='verification_primary'&&original.operation_id===receipt.event.operation_id&&
    original.previous_result_root===w.review_seed?.receipt?.result_root&&Array.isArray(original.passed_obligations)&&
    original.passed_obligations.length>0&&Buffer.byteLength(requests.rows[0].request_json)===w.first_correction.request_bytes,'first original differs');
  const returns=journal(w.public_outcome_journal,`${prefix}-public-outcomes.jsonl`).rows;
  require(returns.length===2,'known-return inventory differs');
  for(const [index,row] of returns.entries())require(row.schema_version===1&&row.phase===requests.rows[index].stage&&
    row.error===null&&natural(row.public_call_wall_ns)&&same(row.output,[first,exact][index].output)&&
    row.request_digest===`sha256:${hash(requests.rows[index].request_json)}`,'known return/original differs');
  const seed=bound(w.seed_feedback,`${prefix}-seed.json`),locator=JSON.parse(bytes(w.seed_locator,'fixture-seed-root.json'));
  require(seed.stage==='public_seed_complete'&&same(seed.cut,w.seed_cut)&&same(seed.shape,w.seed_shape)&&
    seed.ledger_bytes===w.seed_cut.byte_boundary&&natural(seed.wall_ns)&&seed.complete_readable_bytes===null&&
    locator.fixture_root===w.fixture_root&&locator.requests===w.seed_request_journal&&locator.outcomes===w.seed_outcome_journal,'seed binding differs');
  const setup=journal(w.seed_request_journal,'fixture-seed-requests.jsonl'),outcomes=journal(w.seed_outcome_journal,'fixture-seed-outcomes.jsonl');
  require(setup.rows.length===outcomes.rows.length&&seed.request_journal_bytes===setup.bytes&&seed.outcome_journal_bytes===outcomes.bytes&&
    w.setup_journal_cost?.records===setup.rows.length&&w.setup_journal_cost.bytes===setup.bytes,'seed retention totals differ');
  verifyNG003RetainedSeed(setup,outcomes,w,declaration,require,smallWitness);
  require(w.setup_ledger_bytes===w.seed_cut.byte_boundary&&Object.values(w.setup_events_by_action??{}).every(natural)&&
    Object.values(w.setup_events_by_action??{}).reduce((a,b)=>a+b,0)===w.seed_cut.last_sequence&&
    same(w.fixed_review_invariants?.candidate_ref,candidate)&&w.fixed_review_invariants.candidate?.state==='frozen'&&
    w.fixed_review_invariants.reviewer_occupancy?.length===1&&w.fixed_review_invariants.review_slots?.length===1&&
    w.fixed_review_invariants.review_slots[0].slot==='verification_primary'&&same(w.fixed_review_invariants.review_slots[0].open_findings,[]),
    'seed inventory/fixed review differs');
  return {test:testName,passed:1,failed:0,ignored:0,report,observations_complete:true,measurements_complete:false,
    diagnostic_only:true,performance_comparison:'not_evaluated',work_package_acceptance:false,failures:[],
    unknown_work:['T1000_resource_feasibility','complete_historical_prefix_reads','10000_100000_history','RF_complete_endpoint_equivalence']};
}

// Closed RF-history row oracle. The complete verifier supplies a cut already
// checked against cold position, stored event/receipt and chunk continuity.
// Small direct controls exercise these branches, not actual large-cut history.
export function verifyNG003RFHistoryMutation(row,phase,receipt,afterCut,root) {
  return verifyNG003RFMutation(row,phase,receipt,afterCut,root,false);
}

function verifyNG003RFMutation(row,phase,receipt,afterCut,root,firstOnly,contract={prefix:'ng003-rf-review-history',targets:[10000,100000]}) {
  const require=(ok,message)=>demand(ok,'NG003 RF history mutation: '+message);
  const same=isDeepStrictEqual,natural=value=>Number.isSafeInteger(value)&&value>=0;
  const positive=value=>natural(value)&&value>0,text=value=>typeof value==='string'&&value.length>0;
  const bridge=/^H\d{5}_bridge$/.test(phase);
  const historical=/^H\d{5}_generated_exact_retry$/.test(phase)||
    /^review_(earliest|latest)_exact_retry$/.test(phase);
  require(firstOnly?['equivalence_0','review_earliest_exact_retry'].includes(phase):
    phase==='equivalence_0'||bridge||historical,'unknown mutation phase');
  require(row?.phase===phase&&row.kind==='public_review_correct'&&row.error===null&&
    row.output?.commit==='committed'&&same(row.output.receipt,receipt)&&
    text(receipt?.result_root)&&text(receipt?.event?.operation_id)&&
    natural(row.wall_ns)&&natural(row.known_outcome_persist_wall_ns),'public result differs');
  if(historical) {
    require(afterCut===null&&same(row.output.publication,{status:'historical'}),
      'retry did not preserve separately scoped historical Exact');
  } else {
    require(positive(afterCut?.last_sequence)&&receipt.event.sequence===afterCut.last_sequence&&
      receipt.event.generation_id===afterCut.generation_id&&receipt.event.event_digest===afterCut.last_digest,
      'public receipt differs from verified actual after cut');
  }
  // This applies to every true bridge, including mutation-only nonsamples.
  if(bridge)require(row.work?.replay?.full_authority_scans===0,'bridge replays full authority');
  const sample=phase==='equivalence_0'||
    bridge&&contract.targets.includes(afterCut.last_sequence);
  const wallScope=historical?'historical_exact':sample?'mutation_read_after_pretty':'mutation_only';
  require(row.wall_scope===wallScope,'timing scope differs from phase/actual cut');
  if(sample) {
    require(row.read_after_and_pretty_serialization_included===true&&positive(row.readable_output_bytes)&&
      same(row.read_after_result,{result_root:receipt.result_root,operation_id:receipt.event.operation_id}),
      'complete sample read-after missing');
    const name=firstOnly?ng003RFFirstReadableName:phase==='equivalence_0'?`${contract.prefix}-first-readable.json`:
      `${contract.prefix}-N${afterCut.last_sequence}-readable.json`;
    const reference=row.readable_output_original;
    require(reference?.path===join(root,name)&&natural(reference.persist_and_digest_wall_ns)&&text(reference.scope),
      'sample readable original missing');
    const raw=rfProbeReadableReference(reference.path);
    require(reference.bytes===raw.bytes&&reference.digest===`sha256:${raw.digest}`&&
      raw.bytes===row.readable_output_bytes,'readable bytes changed/incomplete');
  } else {
    require(row.read_after_and_pretty_serialization_included===false&&
      row.readable_output_bytes===null&&row.readable_output_original===null&&row.read_after_result===null,
      'nonsample/Exact must explicitly exclude readable output');
  }
  return {readable_sample:sample,wall_scope:wallScope};
}

export function verifyNG003RFReviewHistory(result,binary,binaryDigest,directory) {
  const require=(ok,message)=>demand(ok,'NG003 RF review history: '+message);
  const same=isDeepStrictEqual,natural=value=>Number.isSafeInteger(value)&&value>=0;
  const positive=value=>natural(value)&&value>0,text=value=>typeof value==='string'&&value.length>0;
  require(result.status===0&&result.signal==null&&typeof result.stdout==='string','process incomplete');
  require(passedNamedLibtest(result.stdout,ng003BenchmarkTest),'exact release test did not pass');
  const reports=benchmarkReports(result.stdout,'ng003','rf-review-history');
  require(reports.length===1&&['public-history','review-scale','rf-declaration-probe','rf-first-feedback','rf-count-history'].every(workload=>
    benchmarkReports(result.stdout,'ng003',workload).length===0)&&benchmarkReports(result.stdout,'rf').length===0,'mixed/missing report');
  const report=reports[0];
  require(report.schema_version===1&&report.completed===true&&report.stage==='complete'&&report.fatal_error===null&&report.mode==='collect'&&
    report.diagnostic_only===true&&report.work_package_acceptance===false&&report.performance_comparison==='not_evaluated','incomplete/broadened claims');
  require(report.readable_sampling===ng003RFHistoryReadableSampling&&
    report.timing_contract===ng003RFHistoryTimingContract,'readable sampling/timing contract differs');
  require(same(report.fixture,{kind:'rf-review-history-t1000-m1-v1',plan_work_packages:1000,retained_tracks:1,
    target_cuts:[10000,100000],history_route:'work_package_review_correct',history_work_package:'T-1',history_slot:'verification_primary',sample_events:0}),
    'closed workload differs');
  require(report.environment?.profile==='release'&&report.environment.app_configuration==='test/release'&&
    report.environment.keelume_binary===binary&&report.environment.keelume_binary_digest===`sha256:${binaryDigest}`&&
    text(report.environment.os)&&text(report.environment.arch),'environment/binary differs');
  const {witness,operation_ids,...verified}=verifyNG003RFHistoryBody(report,directory,{
    prefix:'ng003-rf-review-history',kind:'ng003-generated-rf-review-history',work_packages:1000,
    targets:[10000,100000],requireRollover:true,runOriginal:true});
  return verified;
}

function verifyNG003RFHistoryBody(report,directory,contract) {
  const require=(ok,message)=>demand(ok,'NG003 RF correction prefix: '+message);
  const same=isDeepStrictEqual,natural=value=>Number.isSafeInteger(value)&&value>=0;
  const positive=value=>natural(value)&&value>0,text=value=>typeof value==='string'&&value.length>0;
  const {prefix,kind,work_packages,targets,requireRollover}=contract;
  require(isAbsolute(directory),'actual original directory required');
  const root=realpathSync(directory);
  const bytes=(path,name)=>{
    require(path===join(root,name)&&lstatSync(path).isFile()&&realpathSync(path)===path,'unresolved/nonflat original: '+name);
    return readFileSync(path);
  };
  const bound=(reference,name)=>{
    require(reference&&positive(reference.bytes)&&/^sha256:[a-f0-9]{64}$/.test(reference.digest),'original binding missing: '+name);
    const raw=bytes(reference.path,name);
    require(raw.length===reference.bytes&&`sha256:${hash(raw)}`===reference.digest,'original changed: '+name);
    return JSON.parse(raw.toString('utf8'));
  };
  const journal=(path,name)=>{
    const raw=bytes(path,name),utf8=raw.toString('utf8');
    require(utf8.endsWith('\n')&&Buffer.from(utf8).equals(raw),'partial/non-UTF8 journal: '+name);
    const rows=utf8.slice(0,-1).split('\n').map(line=>JSON.parse(line));
    require(rows.length>0,'empty journal: '+name);return {rows,bytes:raw.length};
  };
  if(contract.runOriginal)require(same(JSON.parse(bytes(join(root,'ng003-rf-review-history-run.json'),'ng003-rf-review-history-run.json')),report),'run original differs');
  const declaration=bound(report.declaration_original,`${prefix}-declaration.json`);
  const expected=ng003RFDeclaration(work_packages),refs=expected.responsibility_contract.definitions[0].source_refs;
  require(same(declaration,expected),'RF declaration weakened or mapped beyond project_id');
  const w=bound(report.witness_original,`${kind}.json`);
  require(w.schema_version===1&&w.kind===kind&&w.completed===true&&w.stage==='complete'&&
    w.fatal_error===null&&w.diagnostic_only===true&&w.work_package_acceptance===false&&w.large_generator_ready===false&&
    w.fixture_retained_for_diagnosis===false&&w.natural_rollover_required===requireRollover&&w.rollover_requirement_met===true&&
    w.generated_event_limit===null&&w.chunk_schedule===null&&w.all_historical_prefix_reads_observed===false&&
    w.unobserved_canonical_prefix_bytes===null&&same(w.chunk_bounds,{events:1024,soft_bytes:4194304,minimum_events:1,product_threshold_changed:false}),
    'witness incomplete or limits broadened');
  require([report.limitations,w.limitations].every(rows=>Array.isArray(rows)&&rows.length>0&&rows.every(text)),'limitations missing');
  require(same(w.rf_declaration_shape,{plan_work_packages:work_packages,requirements:work_packages,dependency_edges:work_packages-1,frontier:['T-1'],
    non_goals:declaration.non_goals,responsibility_definitions:1,source_refs:refs.length,required_support:{kind:'all_work_packages'},only_project_id_mapped:true}),
    'observed RF shape differs');
  verifyNG003RFHistoryCutsBody(w,work_packages,targets);
  require(same(bound(w.first_feedback,`${prefix}-first.json`),w.first_correction),'first feedback differs');
  const seed=bound(w.seed_feedback,`${prefix}-seed.json`);
  require(seed.stage==='public_seed_complete'&&same(seed.cut,w.seed_cut)&&same(seed.shape,w.seed_shape)&&
    seed.ledger_bytes===w.seed_cut.byte_boundary&&natural(seed.wall_ns)&&seed.complete_readable_bytes===null,'seed feedback differs');
  for(const [index,row] of w.target_cuts.entries())require(same(bound(row.original,`${prefix}-N${targets[index]}.json`),row.observation),'target original differs');
  require(Array.isArray(w.observations)&&Array.isArray(w.chunks)&&w.chunks.length>0,'chunk observations missing');
  const observed=journal(w.observation_journal,`${prefix}-observations.jsonl`).rows;
  require(observed.every(row=>['observations','chunks'].includes(row.kind))&&['observations','chunks'].every(kind=>
    same(observed.filter(row=>row.kind===kind).map(row=>row.observation),w[kind])),'observation originals differ');
  require(new Set(w.observations.map(row=>row.phase)).size===w.observations.length&&w.observations.every(row=>row.error==null),'duplicate/failed observation');
  const observation=(phase,kind)=>{
    const row=w.observations.find(row=>row.phase===phase);
    require(row?.kind===kind&&natural(row.wall_ns),'missing observation: '+phase);return row;
  };
  const shape=value=>require(value?.work_package_tracks===1&&same(Object.keys(value.owner_payload_bytes??{}).sort(),
    ['Bootstrap','Planning','Review','WorkPackage'])&&Object.values(value.owner_payload_bytes).every(positive),'M/four-owner shape differs');
  const coverage=(value,cut)=>require(['generation_id','last_sequence','last_digest','byte_boundary'].every(key=>same(value?.[key],cut[key]))&&
    text(value.source_inputs_digest),'locator coverage differs');
  const position=value=>{
    const cut=value?.cut,anchor=value?.base_anchor;
    require(cut?.generation_id===w.seed_cut.generation_id&&positive(cut.last_sequence)&&text(cut.last_digest)&&positive(cut.byte_boundary)&&
      typeof value.rollover_due==='boolean'&&typeof value.used_previous_base==='boolean','invalid position');
    shape(value.current_shape);
    require(value.pointer===null?anchor===null:same(anchor,value.pointer?.body?.[value.used_previous_base?'previous':'current']?.anchor),'base selector differs');
    require(natural(value.tail_events)&&natural(value.tail_bytes)&&natural(value.uncovered_bytes)&&
      value.tail_events===cut.last_sequence-(anchor?.sequence??0)&&value.tail_bytes===cut.byte_boundary-(anchor?.byte_boundary??0)&&
      value.uncovered_bytes===cut.byte_boundary-value.locator_coverage?.byte_boundary,'tail/coverage bytes differ');
  };
  const owners=phase=>{
    const row=observation(phase,'full_owner_boundary_comparison');
    require(row.owners===4&&positive(row.expected_owner_payload_bytes)&&row.expected_owner_payload_bytes===row.actual_owner_payload_bytes,'full owner comparison missing');
  };
  const stored=(phase,cut)=>{
    const row=observation(phase,'stored_event_artifact_exact'),event=row.receipt?.event;
    require(row.four_owner_states_compared===true&&row.public_read_after_included===false&&positive(row.event_bytes)&&row.artifact_bytes===0&&
      event?.generation_id===cut.generation_id&&event.sequence===cut.last_sequence&&event.event_digest===cut.last_digest&&
      text(event.operation_id)&&text(row.receipt.result_root),'stored event/receipt differs');return row;
  };
  const publicOriginals=new Map(),publicResults=new Map();
  const mutation=(phase,receipt,afterCut=null)=>{
    const row=observation(phase,'public_review_correct');
    verifyNG003RFMutation(row,phase,receipt,afterCut,root,false,{prefix,targets});
    publicResults.set(phase,row.output);
  };
  shape(w.seed_shape);position(w.first_correction.position);coverage(w.first_correction.position.locator_coverage,w.first_correction.cut);
  require(same(w.first_correction.position.cut,w.first_correction.cut)&&w.first_correction.position.uncovered_bytes===0,'first cut unsettled');
  owners('equivalence_0_owners');observation('equivalence_0_cold','fresh_app_acquisition');
  const first=stored('equivalence_0_check',w.first_correction.cut);
  require(first.event_bytes===w.first_correction.event_bytes,'first event byte mismatch');
  mutation('equivalence_0',first.receipt,w.first_correction.cut);
  const unique=new Set(),candidate={work_package_id:'T-1',revision:2};
  const original=(row,stage)=>{
    require(row?.schema_version===1&&row.stage===stage&&text(row.request_json),'missing/mis-staged complete original: '+stage);
    return JSON.parse(row.request_json);
  };
  const correction=(row,stage)=>{
    const request=original(row,stage);
    require(request.protocol==='keelume/1'&&request.schema_version===1&&request.project_id==='PROJECT'&&
      request.generation_id===w.seed_cut.generation_id&&request.route==='work_package_review_correct'&&same(request.candidate_ref,candidate)&&
      request.slot==='verification_primary'&&text(request.previous_result_root)&&text(request.operation_id)&&
      Array.isArray(request.passed_obligations)&&request.passed_obligations.length>0,'correction original differs');return request;
  };
  require(w.request_journal?.layout==='flat-per-chunk-jsonl'&&Array.isArray(w.request_journals)&&w.request_journals.length===w.chunks.length+1,'journal layout differs');
  let journalBytes=0,journalRecords=0;
  const historyJournal=(index,label)=>{
    const meta=w.request_journals[index],value=journal(meta.path,`${kind}-${label}-requests.jsonl`);
    require(meta.bytes===value.bytes&&meta.records===value.rows.length,'journal metadata differs');
    journalBytes+=value.bytes;journalRecords+=value.rows.length;return value.rows;
  };
  const firstRows=historyJournal(0,'first');require(firstRows.length===1,'first journal must contain one public mutation');
  const firstRequest=correction(firstRows[0],'equivalence_0');unique.add(firstRequest.operation_id);
  require(firstRequest.operation_id===first.receipt.event.operation_id&&firstRequest.previous_result_root===w.review_seed?.receipt?.result_root,'first predecessor differs');
  publicOriginals.set('equivalence_0',firstRows[0].request_json);
  let previous=w.first_correction.position,generated=0,generatedBytes=0,publicBytes=first.event_bytes,rollovers=0,lastReceipt;
  for(const [index,chunk] of w.chunks.entries()) {
    const name=`H${String(index).padStart(5,'0')}`,count=chunk.generated_events;
    require(chunk.chunk===name&&positive(count)&&count<=1024&&positive(chunk.generated_event_bytes)&&chunk.generated_artifact_bytes===0&&
      same(chunk.generated_work_package_ids,[])&&chunk.generated_single_work_package_id==='T-1'&&chunk.bridge_work_package_id==='T-1'&&
      chunk.generated_original_exact_after_bridge===true&&chunk.generated_original_exact_scope==='last generated request in this chunk'&&
      chunk.all_historical_prefix_reads_ruled_out===false,'closed chunk differs');
    const {before,pending,after_bridge:after}=chunk;
    for(const point of [before,pending,after])position(point);
    require(same(before.cut,previous.cut)&&before.uncovered_bytes===0&&same(pending.locator_coverage,before.locator_coverage)&&
      same(pending.pointer,before.pointer)&&pending.cut.last_sequence===before.cut.last_sequence+count&&
      pending.cut.byte_boundary===before.cut.byte_boundary+chunk.generated_event_bytes&&pending.uncovered_bytes===chunk.generated_event_bytes,'generated chunk continuity differs');
    coverage(before.locator_coverage,before.cut);coverage(after.locator_coverage,after.cut);
    const write=observation(`${name}_generated_write`,'fixture_raw_write');
    require(write.generated_events===count&&write.event_bytes===chunk.generated_event_bytes&&write.artifact_bytes===0&&
      write.per_event_app_transaction===false&&write.crash_guarantee===false&&
      ['production_preparation_wall_ns','original_request_persist_wall_ns','raw_write_wall_ns'].every(key=>natural(write[key])),'generated setup cost/effects missing');
    for(const edge of ['generated','bridge','exact']) {owners(`${name}_${edge}_owners`);observation(`${name}_${edge}_cold`,'fresh_app_acquisition');}
    const tail=stored(`${name}_generated_check`,pending.cut),bridge=stored(`${name}_bridge_check`,after.cut);
    require(tail.event_bytes<=chunk.generated_event_bytes&&after.cut.last_sequence===pending.cut.last_sequence+1&&
      after.cut.byte_boundary===pending.cut.byte_boundary+bridge.event_bytes&&after.uncovered_bytes===0,'bridge cut differs');
    const target=targets.includes(after.cut.last_sequence)?after.cut.last_sequence:null;
    mutation(`${name}_bridge`,bridge.receipt,after.cut);
    mutation(`${name}_generated_exact_retry`,tail.receipt);
    require(chunk.normal_rollover_exercised===pending.rollover_due,'rollover observation differs');
    if(pending.rollover_due) {
      rollovers++;
      require(!same(after.pointer,pending.pointer)&&after.base_anchor?.sequence===pending.cut.last_sequence&&
        after.base_anchor.event_digest===pending.cut.last_digest&&after.base_anchor.byte_boundary===pending.cut.byte_boundary&&
        after.tail_events===1&&after.tail_bytes===bridge.event_bytes,'normal rollover base differs');
    } else require(same(after.pointer,pending.pointer),'non-due bridge changed base');
    const rows=historyJournal(index+1,name),last=index===w.chunks.length-1;
    require(rows.length===count+2+(target?6:0)+(last?2:0),'history/sample/Exact original count differs');
    for(let i=0;i<count;i++) {
      const request=correction(rows[i],`${name}_generated_write_${i}`);
      require(request.protocol==='keelume/1'&&!unique.has(request.operation_id),'duplicate generated/public operation');unique.add(request.operation_id);
      if(i===0)require(request.previous_result_root===(lastReceipt??first.receipt).result_root,'chunk predecessor differs');
      if(i===count-1)require(request.operation_id===tail.receipt.event.operation_id,'last generated receipt lacks original');
    }
    const request=correction(rows[count],`${name}_bridge`);
    require(!unique.has(request.operation_id)&&request.operation_id===bridge.receipt.event.operation_id&&
      request.previous_result_root===tail.receipt.result_root,'bridge original/predecessor differs');unique.add(request.operation_id);
    original(rows[count+1],`${name}_generated_exact_retry`);
    require(rows[count+1].request_json===rows[count-1].request_json,'generated retry is not byte-identical');
    for(const offset of [count,count+1])publicOriginals.set(rows[offset].stage,rows[offset].request_json);
    if(target) {
      const lanes=['plan_query','work_package_query','preparation_context','review_packet','operation_exact','operation_missing'];
      for(const [offset,lane] of lanes.entries()) {
        const row=rows[count+2+offset],input=original(row,`N${target}_sample_${lane}`);
        require(input.generation_id===w.seed_cut.generation_id&&input.project_id==='PROJECT','read-only selector differs');
        if(lane==='operation_exact')require(row.request_json===rows[count].request_json,'operation query is not original Exact');
        if(lane==='operation_missing')require(!unique.has(input.operation_id),'Missing query uses committed operation');
      }
      const snapshot=w.target_cuts.find(row=>row.observation.cut.last_sequence===target)?.observation;
      require(same(snapshot?.position,after)&&snapshot.actual.generated_events===generated+count&&
        snapshot.actual.public_new_work_package_events===index+2&&snapshot.actual.generated_event_bytes===generatedBytes+chunk.generated_event_bytes&&
        snapshot.actual.public_event_bytes===publicBytes+bridge.event_bytes&&snapshot.cumulative_request_journal_bytes<=journalBytes,'target snapshot prefix differs');
    }
    if(last)for(const [offset,edge,receipt,source] of [
      [rows.length-2,'earliest',first.receipt,firstRows[0].request_json],
      [rows.length-1,'latest',bridge.receipt,rows[count].request_json]]) {
      original(rows[offset],`review_${edge}_exact_retry`);require(rows[offset].request_json===source,'extreme retry changed original');
      publicOriginals.set(rows[offset].stage,source);mutation(rows[offset].stage,receipt);
      observation(`review_${edge}_exact_cold`,'fresh_app_acquisition');
      const unchanged=observation(`review_${edge}_exact_unchanged`,'historical_exact_without_new_event');
      require(same(unchanged.receipt,receipt)&&unchanged.four_owner_states_compared===true&&unchanged.fixed_review_invariants_unchanged===true,'Exact changed current owners');
    }
    generated+=count;generatedBytes+=chunk.generated_event_bytes;publicBytes+=bridge.event_bytes;previous=after;lastReceipt=bridge.receipt;
  }
  const chunks=w.chunks.length;
  for(const [key,value] of Object.entries({generated_events:generated,generated_event_bytes:generatedBytes,generated_artifact_bytes:0,
    public_new_work_package_events:chunks+1,public_event_bytes:publicBytes,public_artifact_bytes:0,public_save_calls_started:0,
    public_review_calls_started:2*chunks+3,public_exact_retries:chunks+2,preview_calls:generated+chunks+1,full_owner_comparisons:3*chunks+3}))
    require(w.actual[key]===value,'actual counter differs: '+key);
  require((!requireRollover||rollovers>0)&&w.normal_rollover_count===rollovers&&same(w.final_cut,previous.cut)&&
    same(w.final_position.cut,w.final_cut)&&w.final_position.uncovered_bytes===0&&
    w.request_journal.bytes===journalBytes&&w.request_journal.records===journalRecords&&journalRecords===generated+2*chunks+3+6*targets.length,'final accounting differs');
  position(w.final_position);coverage(w.final_position.locator_coverage,w.final_cut);
  const returns=journal(w.public_outcome_journal,`${prefix}-public-outcomes.jsonl`).rows;
  require(returns.length===publicResults.size&&new Set(returns.map(row=>row.phase)).size===returns.length,'known-return inventory differs');
  for(const row of returns)require(row.schema_version===1&&row.error===null&&natural(row.public_call_wall_ns)&&
    same(row.output,publicResults.get(row.phase))&&row.request_digest===`sha256:${hash(publicOriginals.get(row.phase)??'')}`,'known receipt/original differs');
  const locator=JSON.parse(bytes(w.seed_locator,'fixture-seed-root.json'));
  require(locator.fixture_root===w.fixture_root&&locator.requests===w.seed_request_journal&&locator.outcomes===w.seed_outcome_journal,'seed locator differs');
  const setup=journal(w.seed_request_journal,'fixture-seed-requests.jsonl'),outcomes=journal(w.seed_outcome_journal,'fixture-seed-outcomes.jsonl');
  require(setup.rows.length===outcomes.rows.length&&seed.request_journal_bytes===setup.bytes&&seed.outcome_journal_bytes===outcomes.bytes&&
    w.setup_journal_cost?.records===setup.rows.length&&w.setup_journal_cost.bytes===setup.bytes,'seed retention totals differ');
  verifyNG003RetainedSeed(setup,outcomes,w,declaration,require);
  require(w.setup_ledger_bytes===w.seed_cut.byte_boundary&&Object.values(w.setup_events_by_action??{}).every(natural)&&
    Object.values(w.setup_events_by_action??{}).reduce((a,b)=>a+b,0)===w.seed_cut.last_sequence,'seed event inventory differs');
  require(same(w.fixed_review_invariants?.candidate_ref,candidate)&&w.fixed_review_invariants.candidate?.state==='frozen'&&
    w.fixed_review_invariants.reviewer_occupancy?.length===1&&w.fixed_review_invariants.review_slots?.length===1&&
    w.fixed_review_invariants.review_slots[0].slot==='verification_primary'&&same(w.fixed_review_invariants.review_slots[0].open_findings,[]),
    'fixed single-slot review invariant differs');
  return {witness:w,operation_ids:[...unique],test:ng003BenchmarkTest,passed:1,failed:0,ignored:0,report,observations_complete:true,measurements_complete:false,
    diagnostic_only:true,performance_comparison:'not_evaluated',work_package_acceptance:false,failures:[],
    unknown_work:['complete_historical_prefix_reads','candidate_heavy_history','100000_public_transactions',
      'nonsample_cut_public_packet_serializer_visibility','RF_complete_endpoint_equivalence']};
}

// Arithmetic/shape controls only. This alone cannot qualify an executed fixture.
export function verifyNG003RFCountTransition(t,target,work_packages) {
  const require=(ok,message)=>demand(ok,'NG003 RF count transition: '+message),same=isDeepStrictEqual;
  const natural=n=>Number.isSafeInteger(n)&&n>=0,positive=n=>natural(n)&&n>0;
  require(t?.reserved_events===11&&t.actual_events===11&&t.before?.last_sequence===target-11&&
    t.transition?.public_mutation_events===9&&t.transition.plan_review_slots===4&&
    same(t.transition.before,t.before)&&t.transition.after.last_sequence===target-2&&
    t.after_record?.last_sequence===target-1&&t.final_cut?.last_sequence===target&&t.sample_events===0,
    'public transition budget/cut differs');
  for(const cut of [t.transition.after,t.after_record,t.final_cut])require(
    cut.generation_id===t.before.generation_id&&positive(cut.byte_boundary)&&cut.byte_boundary>t.before.byte_boundary,
    'transition generation/bytes differ');
  require(t.shape?.current_plan_work_packages===work_packages&&t.shape.work_package_tracks===1&&t.shape.first_frozen===false&&
    t.shape.approved_work_package===false&&same(t.shape.candidate_ref,{work_package_id:'T-1',revision:3})&&
    same(t.shape.plan_ref,{plan_id:'P',revision:6})&&positive(t.shape.packet_obligations)&&
    same(Object.keys(t.shape.owner_payload_bytes??{}).sort(),['Bootstrap','Planning','Review','WorkPackage'])&&
    Object.values(t.shape.owner_payload_bytes).every(positive),'evolved T/M/owner shape differs');
  require(t.shape.lineage?.generation_id===t.final_cut.generation_id&&t.shape.lineage.baseline_approved===null&&
    same(t.shape.lineage.previous_frozen?.reference,{work_package_id:'T-1',revision:2})&&typeof t.shape.lineage_root==='string'&&
    [3,6].every(revision=>t.shape.retained_plan_facts?.some(row=>same(row.plan_ref,{plan_id:'P',revision})&&typeof row.facts_root==='string')),
    'real lineage/old Plan facts missing');
  const rebase=t.transition.request;
  require(rebase?.route==='work_package_revise_frozen'&&same(rebase.previous,{work_package_id:'T-1',revision:2})&&
    same(rebase.plan_ref,t.shape.plan_ref)&&rebase.candidate?.state==='frozen'&&rebase.candidate.revision===3&&
    rebase.evolution?.baseline_approved===null&&Array.isArray(rebase.evolution.equivalences)&&
    rebase.baseline_change?.bindings&&rebase.baseline_change.decision,'actual baseline-change original missing');
  const sources=rebase.candidate.behavior_contract?.sources,basis=rebase.candidate.behavior_contract?.scenarios?.[0]?.basis;
  require(Array.isArray(sources)&&sources.length===t.transition.new_source_count&&sources.length>15&&
    same(sources.map(row=>row.source_id),basis?.map(row=>row.source_id))&&
    sources.every(row=>same(row.applicability,{kind:'applicable',scenario_ids:['S1']}))&&
    basis.every(row=>row.kind==='plan_source'),'target source witnesses not rebuilt');
  require(t.dense_request?.route==='work_package_review_correct'&&same(t.dense_request.candidate_ref,t.shape.candidate_ref)&&
    t.dense_request.review_strategy?.mode==='full'&&t.dense_request.passed_obligations?.length===t.shape.packet_obligations&&
    t.dense_receipt?.event?.sequence===target&&t.dense_receipt.event.generation_id===t.final_cut.generation_id&&
    t.dense_receipt.event.event_digest===t.final_cut.last_digest,'dense original/result differs');
  require(same(t.historical_exact?.map(row=>row.label),['prefix','dense']),'cross-transition Exact witnesses missing');
  for(const row of t.historical_exact)require(row.four_owner_states_unchanged===true&&same(row.cut,t.final_cut)&&
    same(row.publication,{status:'historical'})&&row.request.operation_id===row.receipt.event.operation_id&&
    row.request.generation_id===t.final_cut.generation_id,'Historical Exact scope differs');
  require(same(t.historical_exact[1].request,t.dense_request)&&same(t.historical_exact[1].receipt,t.dense_receipt),
    'dense Exact did not use original');
  const lanes=['plan_query','work_package_query','preparation_context','review_packet','operation_exact','operation_missing'];
  require(same(Object.keys(t.metrics??{}).sort(),[...lanes].sort()),'six read-only lanes missing');
  for(const lane of lanes) {
    const m=t.metrics[lane];
    require(m?.status==='measured'&&m.samples_ns?.length===1&&natural(m.samples_ns[0])&&m.p95_ns===null&&
      m.p50_ns===m.samples_ns[0]&&m.max_ns===m.samples_ns[0]&&same(m.errors,[])&&
      m.output_bytes?.length===1&&positive(m.output_bytes[0]),'incomplete read-only observation: '+lane);
  }
  require(natural(t.endpoint_wall_ns)&&t.endpoint_wall_scope==='mutation-read-after-pretty-including-fixture-request-return-journals',
    'endpoint cost scope differs');
  return {target,transition_events:11,sample_events:0};
}

export function verifyNG003RFCountHistory(result,binary,binaryDigest,directory,smallWitness=false) {
  const require=(ok,message)=>demand(ok,'NG003 RF count history: '+message),same=isDeepStrictEqual;
  const natural=n=>Number.isSafeInteger(n)&&n>=0,positive=n=>natural(n)&&n>0;
  const targets=smallWitness?[64,96]:[10000,100000],work_packages=1000;
  const testName=smallWitness?'compile::v01_benchmark::ng003_task4_rf_count_history_small':ng003BenchmarkTest;
  require(typeof smallWitness==='boolean'&&result.status===0&&result.signal==null,'process incomplete');
  require(passedNamedLibtest(result.stdout??'',testName),'exact release test did not pass');
  const reports=benchmarkReports(result.stdout,'ng003','rf-count-history');
  require(reports.length===1&&['public-history','review-scale','rf-declaration-probe','rf-review-history','rf-first-feedback']
    .every(workload=>benchmarkReports(result.stdout,'ng003',workload).length===0)&&benchmarkReports(result.stdout,'rf').length===0,'mixed/missing report');
  const report=reports[0],root=realpathSync(directory);
  require(isAbsolute(directory)&&root===directory&&report.schema_version===1&&report.completed===true&&report.stage==='complete'&&
    report.fatal_error===null&&report.mode==='collect'&&report.diagnostic_only===true&&
    report.work_package_acceptance===false&&report.performance_comparison==='not_evaluated','incomplete/broadened claims');
  require(same(report.fixture,{kind:smallWitness?'rf-count-history-t4-to-t1000-m1-small-v1':'rf-count-history-t4-to-t1000-m1-v1',
    targets,seed_plan_work_packages:4,final_plan_work_packages:work_packages,retained_tracks:1,separate_generations:true,transition_reserve:11}),
    'closed distribution differs');
  require(report.environment?.profile==='release'&&report.environment.app_configuration==='test/release'&&
    report.environment.keelume_binary===binary&&report.environment.keelume_binary_digest===`sha256:${binaryDigest}`,'binary/environment differs');
  const file=(base,path,name)=>{
    require(path===join(base,name)&&lstatSync(path).isFile()&&realpathSync(path)===path,'nonflat/unresolved original: '+name);
    return readFileSync(path);
  };
  require(same(JSON.parse(file(root,join(root,'ng003-rf-count-history-run.json'),'ng003-rf-count-history-run.json')),report),'run original differs');
  require(report.cases?.length===2&&same(report.cases.map(row=>row.target),targets),'both independent cases required');
  const generations=new Set();
  const inventory=(value,generation)=>{
    require(value?.generation_id===generation&&['base_files','base_bytes','locator_files','locator_bytes'].every(key=>natural(value[key]))&&
      value.locator_directory_exists===true&&value.locator_files>0&&value.locator_bytes>0&&
      typeof value.base_directory_exists==='boolean'&&(value.base_directory_exists||value.base_files===0&&value.base_bytes===0)&&
      typeof value.base_path==='string'&&value.base_path.endsWith('/.keelume/current-v3')&&
      value.locator_path===value.base_path.slice(0,-'current-v3'.length)+'.runtime/operations-v3'&&
      typeof value.scope==='string','retained base/locator inventory missing');
  };
  for(const row of report.cases) {
    const base=join(root,`rf-count-N${row.target}`);
    require(row.directory===base&&lstatSync(base).isDirectory()&&realpathSync(base)===base,'generation directory differs');
    const checked=verifyNG003RFHistoryBody({...row,limitations:report.limitations},base,{
      prefix:'ng003-rf-count-history-prefix',kind:'ng003-generated-rf-count-history-prefix',
      work_packages:4,targets:[row.target-11],requireRollover:row.target>1000,runOriginal:false});
    const w=checked.witness,t=w.count_transition,generation=w.seed_cut.generation_id;
    require(!generations.has(generation),'targets reused one generation');generations.add(generation);
    verifyNG003RFCountTransition(t,row.target,work_packages);
    require(same(t.before,w.final_cut),'prefix/transition gap');
    for(const chunk of w.chunks)inventory(chunk.retained_storage,generation);
    inventory(t.retained_storage,generation);
    const journal=(path,name)=>{
      const raw=file(base,path,name),utf8=raw.toString('utf8');
      require(utf8.endsWith('\n')&&Buffer.from(utf8).equals(raw),'partial/non-UTF8 original: '+name);
      return utf8.slice(0,-1).split('\n').map(line=>JSON.parse(line));
    };
    const inputs=journal(t.request_journal,'count-transition-requests.jsonl');
    const outcomes=journal(t.outcome_journal,'count-transition-outcomes.jsonl');
    require(inputs.length===outcomes.length&&inputs.length>11,'transition original/return inventory differs');
    const unique=new Set(checked.operation_ids);
    const seedOutcomes=journal(w.seed_outcome_journal,'fixture-seed-outcomes.jsonl');
    for(const outcome of seedOutcomes.filter(row=>row.commit==='committed')) {
      require(!unique.has(outcome.operation_id),'seed operation reused in prefix');unique.add(outcome.operation_id);
    }
    const committed=[];
    for(const [index,input] of inputs.entries()) {
      const output=outcomes[index],request=JSON.parse(input.request_json);
      require(input.schema_version===1&&input.kind==='fixture-public-request'&&output.schema_version===1&&
        output.kind==='fixture-public-return'&&output.family===input.family&&output.action===input.action&&output.error===null&&
        output.request_bytes===Buffer.byteLength(input.request_json)&&natural(output.public_call_wall_ns)&&
        request.generation_id===generation,'transition request/return pairing differs');
      if(output.commit!=='committed')continue;
      require(output.operation_id===request.operation_id&&output.receipt?.event?.operation_id===request.operation_id&&
        output.receipt.event.generation_id===generation,'transition receipt/original differs');
      if(output.publication?.status==='historical')continue;
      require(!unique.has(request.operation_id),'generation operation reused');unique.add(request.operation_id);
      committed.push({request,receipt:output.receipt});
    }
    require(committed.length===11&&committed.every((item,index)=>item.receipt.event.sequence===t.before.last_sequence+index+1),
      'public transition event sequence differs');
    const routes=committed.map(row=>row.request.route);
    require(same(routes.slice(0,2),['plan_save_draft','plan_freeze'])&&
      routes.slice(2,6).every(route=>['plan_review_record','plan_review_correct'].includes(route))&&
      same(routes.slice(6),['plan_approve','plan_select','work_package_revise_frozen','work_package_review_record','work_package_review_correct']),
      'complete public transition routes differ');
    const declaration=structuredClone(committed[0].request.candidate);
    declaration.project_id='V01';declaration.revision=1;
    require(same(declaration,ng003RFDeclaration(work_packages))&&same(committed[8].request,t.transition.request)&&
      same(committed[8].receipt,t.transition.receipt)&&same(committed[10].request,t.dense_request)&&
      same(committed[10].receipt,t.dense_receipt),'RF declaration/rebase/dense original differs');
    const historical=outcomes.map((output,index)=>({output,input:inputs[index]})).filter(row=>row.output.publication?.status==='historical');
    require(historical.length===2,'two actual mutation Exact returns required');
    for(const [index,row] of historical.entries())require(same(JSON.parse(row.input.request_json),t.historical_exact[index].request)&&
      same(row.output.receipt,t.historical_exact[index].receipt),'cross-transition Exact original/receipt differs');
    const prefixFirst=JSON.parse(journal(w.request_journals[0].path,'ng003-generated-rf-count-history-prefix-first-requests.jsonl')[0].request_json);
    require(same(prefixFirst,t.historical_exact[0].request),'prefix Exact is not the original');
    const reads=journal(t.sample_request_journal,'count-read-inputs.jsonl');
    require(same(reads.map(row=>row.lane),['plan_query','work_package_query','preparation_context','review_packet','operation_exact','operation_missing']),
      'read-only original inventory differs');
    for(const row of reads) {
      const request=JSON.parse(row.request_json);require(request.generation_id===generation&&request.project_id==='PROJECT','read-only selector differs');
      if(row.lane==='operation_exact')require(same(request,t.dense_request),'read-only Exact changed original');
      if(row.lane==='operation_missing')require(!unique.has(request.operation_id),'Missing reused a committed operation');
    }
    require(t.readable_original?.path===join(base,'ng003-rf-count-history-final-readable.json'),'dense readable original missing');
    const readable=rfProbeReadableReference(t.readable_original.path);
    require(positive(readable.bytes)&&t.readable_original.bytes===readable.bytes&&
      t.readable_original.digest===`sha256:${readable.digest}`,'dense readable original changed');
  }
  return {test:testName,passed:1,failed:0,ignored:0,report,observations_complete:true,measurements_complete:false,
    diagnostic_only:true,performance_comparison:'not_evaluated',work_package_acceptance:false,failures:[],
    unknown_work:['dense_history_distribution','common_generation_growth_slope','100000_public_transactions','RF_complete_endpoint_equivalence']};
}

// Closed arithmetic only; original retention and actual libtest completion are
// checked by verifyNG003RFReviewHistory. Synthetic tests cannot create evidence.
export function verifyNG003RFHistoryCuts(w) {
  return verifyNG003RFHistoryCutsBody(w,1000,[10000,100000]);
}

function verifyNG003RFHistoryCutsBody(w,work_packages,targets) {
  const require=(ok,message)=>demand(ok,'NG003 RF review-history cuts: '+message);
  const natural=value=>Number.isSafeInteger(value)&&value>=0;
  const positive=value=>natural(value)&&value>0;
  require(w?.readable_sampling===ng003RFHistoryReadableSampling&&
    w.timing_contract===ng003RFHistoryTimingContract,'readable sampling/timing contract differs');
  require(w?.distribution?.current_plan_work_packages===work_packages&&w.distribution.retained_work_package_tracks===1&&
    w.distribution.event_route==='work_package_review_correct','T is declared WorkPackages, M is one retained track');
  require(isDeepStrictEqual(w.history_targets,targets)&&w.sample_events===0,'closed targets/samples differ');
  const seed=w.seed_cut,first=w.first_correction;
  require(positive(seed?.last_sequence)&&seed.last_sequence+2<targets[0]&&positive(seed.byte_boundary),'seed cut missing');
  require(first?.stage==='first_legal_public_correction_complete'&&first.cut?.last_sequence===seed.last_sequence+1&&
    positive(first.event_bytes)&&first.cut.byte_boundary===seed.byte_boundary+first.event_bytes&&
    positive(first.request_bytes)&&positive(first.readable_output_bytes)&&natural(first.wall_ns)&&
    first.actual?.generated_events===0&&first.actual.public_new_work_package_events===1&&
    first.actual.generated_event_bytes===0&&first.actual.public_event_bytes===first.event_bytes,'first legal correction differs');
  require(Array.isArray(w.target_cuts)&&w.target_cuts.length===targets.length,'both actual target cuts required');
  const lanes=['plan_query','work_package_query','preparation_context','review_packet','operation_exact','operation_missing'];
  let previous=first.cut;
  for(const [index,entry] of w.target_cuts.entries()) {
    const t=entry.observation,a=t?.actual,target=targets[index];
    require(t?.stage==='target_cut_complete'&&t.cut?.last_sequence===target&&t.sample_events===0&&
      t.cut.generation_id===seed.generation_id&&t.cut.byte_boundary>previous.byte_boundary&&
      ['generated_events','public_new_work_package_events','generated_event_bytes','public_event_bytes'].every(key=>positive(a?.[key]))&&
      seed.last_sequence+a.generated_events+a.public_new_work_package_events===target&&
      seed.byte_boundary+a.generated_event_bytes+a.public_event_bytes===t.cut.byte_boundary&&
      a.generated_artifact_bytes===0&&a.public_artifact_bytes===0,'target event/byte accounting differs');
    require(isDeepStrictEqual(Object.keys(t.metrics??{}).sort(),[...lanes].sort()),'six read-only lanes required');
    for(const lane of lanes) {
      const m=t.metrics[lane];
      require(m?.status==='measured'&&Array.isArray(m.samples_ns)&&m.samples_ns.length===1&&
        natural(m.samples_ns[0])&&m.p95_ns===null&&m.p50_ns===m.samples_ns[0]&&m.max_ns===m.samples_ns[0]&&
        isDeepStrictEqual(m.errors,[])&&Array.isArray(m.output_bytes)&&m.output_bytes.length===1&&
        positive(m.output_bytes[0]),'incomplete single-sample lane or p95 claim: '+lane);
    }
    previous=t.cut;
  }
  require(isDeepStrictEqual(w.final_cut,previous),'final cut is not exactly N=100000');
  for(const key of ['generated_events','public_new_work_package_events','generated_event_bytes','public_event_bytes'])
    require(w.actual?.[key]===w.target_cuts.at(-1).observation.actual[key],'post-target mutation/count drift: '+key);
  return {target_cuts:targets,sample_events:0};
}

// These complete-output diagnostics can exceed a whole-file Buffer budget.
// Hash retained bytes incrementally; this does not parse or truncate the output.
function rfProbeReadableReference(path) {
  demand(isAbsolute(path)&&([ng003RFReadableName,ng003RFFirstReadableName,...ng003RFHistoryReadableNames].includes(basename(path))||/^ng003-rf-count-history-(prefix-(first|N\d+)|final)-readable\.json$/.test(basename(path)))&&
    lstatSync(path).isFile()&&realpathSync(path)===path,'RF probe readable original must be a regular resolved file');
  const fd=openSync(path,'r'),digest=createHash('sha256'),buffer=Buffer.alloc(1024*1024);
  let bytes=0;
  try {
    const before=fstatSync(fd);
    for(;;) {
      const count=readSync(fd,buffer,0,buffer.length,null);
      if(count===0)break;
      digest.update(buffer.subarray(0,count));bytes+=count;
    }
    const after=fstatSync(fd),named=lstatSync(path);
    demand(before.isFile()&&bytes===before.size&&
      ['dev','ino','size','mtimeMs','ctimeMs'].every(key=>before[key]===after[key]&&after[key]===named[key]),
      'RF probe readable original changed during hashing');
  } finally {closeSync(fd);}
  return {path,digest:digest.digest('hex'),bytes};
}

export function benchmarkRequiredOriginals(directory,standalone=false) {
  // The benchmark owns flat command logs plus its two Evidence diagnostic
  // directories. Raw statistical samples also remain in benchmark.stdout.
  const paths=[];
  for(const row of readdirSync(directory,{withFileTypes:true})) {
    if(standalone&&row.name==='retention.control')continue;
    if(row.isFile()&&row.name!=='benchmark-summary.json')paths.push(join(directory,row.name));
    else if(row.name.startsWith('rf-count-')) {
      demand(/^rf-count-N(64|96|10000|100000)$/.test(row.name)&&row.isDirectory()&&
        realpathSync(join(directory,row.name))===join(directory,row.name),'unexpected/unresolved count-history directory');
      for(const file of readdirSync(join(directory,row.name),{withFileTypes:true})) {
        const path=join(directory,row.name,file.name);
        demand(file.isFile()&&lstatSync(path).isFile()&&realpathSync(path)===path,
          'count-history originals must be resolved flat regular files');
        paths.push(path);
      }
    }
    else if(row.isDirectory()&&/^evidence-\d+$/.test(row.name)) {
      for(const file of readdirSync(join(directory,row.name),{withFileTypes:true})) {
        demand(file.isFile(),'unexpected nested benchmark raw directory');
        paths.push(join(directory,row.name,file.name));
      }
    }
  }
  return [...new Set(paths)].sort().flatMap(path=>([ng003RFReadableName,ng003RFFirstReadableName,...ng003RFHistoryReadableNames].includes(basename(path))||/^ng003-rf-count-history-(prefix-(first|N\d+)|final)-readable\.json$/.test(basename(path)))?
    [rfProbeReadableReference(path)]:artifactReferences([path]));
}

export function runBenchmark(mode,sharedInstalled=null,suite='ng003',workload='public-history',parentRun=null) {
    demand(['strict','collect'].includes(mode)&&suite==='ng003'&&
      (workload==='public-history'||['review-scale','rf-declaration-probe','rf-review-history','rf-first-feedback','rf-count-history'].includes(workload)&&suite==='ng003'&&mode==='collect'),
      'unsupported benchmark suite/mode/workload');
    const reviewScale=workload==='review-scale';
    const rfProbe=workload==='rf-declaration-probe';
    const rfHistory=workload==='rf-review-history';
    const rfFirst=workload==='rf-first-feedback';
    const rfCount=workload==='rf-count-history';
    const started=performance.now(),rules=json(join(ROOT,'architecture/rules.json'));
    demand(JSON.stringify(rules.compiler)===JSON.stringify(PIN),'benchmark rule compiler pin mismatch');
    const command=releaseBenchmarkCommand(rules,suite);
    const fixture=rfCount?'rf-count-history-t4-to-t1000-m1-v1':rfFirst?'rf-first-feedback-t1000-m1-v1':rfHistory?'rf-review-history-t1000-m1-v1':rfProbe?'rf-declaration-t1000-m1-v1':reviewScale?'ng003-review-scale-v1':'ng003-public-owners-v1';
    const output=sharedInstalled?null:prepareRunnerOutput();
    const directory=sharedInstalled?.directory??producerDirectory(output.runRoot,'installed-pilot-');
    const path=join(directory,'benchmark-summary.json');
    const prerequisite=sharedInstalled?.report??join(directory,'preparation.json');
    const summary={schema_version:2,profile:rfCount?ng003RFCountKind:rfFirst?ng003RFFirstKind:rfHistory?ng003RFHistoryKind:rfProbe?'ng003-rf-declaration-probe':reviewScale?'ng003-review-scale-benchmark':'ng003-benchmark',mode,
      suite,...(reviewScale||rfProbe||rfHistory||rfFirst||rfCount?{workload}:{}),installed_prerequisite:null,
      producer_reports:[prerequisite],originals_complete:false,
      fixture,scope:rfCount?
        'NG003 named independent T4 histories with complete public T1000/M1 successors at exact 10k/100k cuts. Not dense-history, common-prefix slope, first-Frozen equivalence, RF comparison, performance PASS or acceptance.':rfFirst?
        'NG003 closed T1000/M1 retained RF seed and first readable public correction, followed by original mutation Exact and cold four-owner equality. No generated chunks, target cuts, T1000 feasibility guarantee, performance comparison or WorkPackage acceptance.':rfHistory?
        'NG003 closed RF-shaped T1000/M1 legal correction history at exact N=10000/100000, first readable correction, cold chunk qualification and read-only cut samples. Diagnostic observation completion is not p95, RF endpoint equivalence, candidate-heavy/public-transaction qualification or WorkPackage acceptance.':rfProbe?
        'NG003 RF-shaped T1000/M1 declaration probe, eight generated corrections and one complete readable public bridge; no final ten-lane sampling. Complete observations are not performance PASS, RF endpoint equivalence, 100k capability or WorkPackage acceptance.':
        reviewScale?
        'NG003 bounded T4/M4 review-history diagnostic with natural rollover and ten final public lanes. Complete observations are not performance PASS, 100k capability, RF comparison or WorkPackage acceptance.':
        'NG003 owned Plan/WorkPackage endpoints only. Pass means complete observations, not RF superiority, WorkPackage acceptance or downstream delivery. Retired historical work requires explicit comparability limits.',pass:false};
    save(path,summary);
    let standalone;
    try {
      if(!sharedInstalled)standalone=standaloneInstalledInputs(output,path,summary,sourceIdentity());
      const installed=sharedInstalled??prepareInstalledBinary(standalone.outputRoot,standalone.options);
      const run=standalone?.run??parentRun;
      summary.installed_prerequisite={...installed,env:undefined};
      const separator=command.indexOf('--');
      const environment={...installed.env,...standalone?.testEnv,KEELUME_NG003_BENCHMARK_MODE:mode,KEELUME_NG003_BENCHMARK_DIRECTORY:installed.directory,
        KEELUME_NG003_BENCHMARK_WORKLOAD:workload,
        ...(rfProbe?{KEELUME_NG003_RF_PROBE_OUTPUT_DISPOSITION:process.env.KEELUME_NG003_RF_PROBE_OUTPUT_DISPOSITION??''}:{})};
      const build=execute('cargo',[`+${PIN.release}`,...command.slice(0,separator-1),'--no-run','--message-format=json'],{
        env:environment,log:join(installed.directory,'benchmark-build'),echoStdout:false,allowFailure:true,cargoOutputGeneration:run?.reference,inputClaimFd:run?.readerFd??null});
      summary.libtest_build={...build,stdout:undefined,stderr:undefined};
      const libtest=selectBenchmarkExecutable(build,environment.CARGO_TARGET_DIR);
      summary.libtest=libtest;
      verifyInstalledBinary(installed.env);
      const runPath=execute(libtest.executable,[benchmarkRunPathTest,'--ignored','--exact','--show-output','--test-threads=1'],{
        env:{...environment,KEELUME_NG003_BENCHMARK_DIRECTORY:installed.directory},
        log:join(installed.directory,'benchmark-run-path'),allowFailure:true,inputClaimFd:run?.readerFd??null});
      summary.run_path_test={...runPath,stdout:undefined,stderr:undefined};
      summary.run_path_witness=verifyBenchmarkRunPath(runPath);
      demand(fileHash(libtest.executable)===libtest.digest,'V04 libtest changed during run-directory witness');
      // Missing host permission must fail before the expensive workload starts.
      const preflight=execute('/usr/bin/time',['-l','/usr/bin/true'],{
        env:environment,log:join(installed.directory,'benchmark-time-preflight'),allowFailure:true});
      demand(preflight.status===0&&commandCompleted(preflight),'V04 Darwin time requires host permission; workload not started');
      benchmarkRuntimeMemory(preflight.stderr);
      save(path,summary);
      const result=execute('/usr/bin/time',['-l',libtest.executable,command[separator-1],...command.slice(separator+1)],{
        env:environment,
        log:join(installed.directory,'benchmark'),allowFailure:true,inputClaimFd:run?.readerFd??null});
      summary.test={...result,stdout:undefined,stderr:undefined};
      demand(result.status===0&&commandCompleted(result),'benchmark execution failed or capture incomplete');
      summary.original_reports=benchmarkReports(result.stdout,suite,workload);
      summary.runtime_memory=benchmarkRuntimeMemory(result.stderr);
      summary.runtime_memory.scope=rfCount?
        'Whole named count-history release libtest across two independent generations, including public transition, full endpoint output and diagnostic original/retained-storage work; excludes compilation. Not per-operation or a comparable dense-history peak.':rfFirst?
        'Whole first-feedback release libtest, including retained public seed, first complete read-after/pretty, mutation Exact, cold comparisons and originals; excludes Cargo/rustc. Not per-operation or simultaneous process-tree peak.':rfHistory?
        'Whole closed T1000/M1 review-history release libtest, including public seed, generated setup, cold bridges, readable samples, originals and diagnostics; excludes Cargo/rustc. Not per-operation or simultaneous process-tree peak.':rfProbe?
        'Whole T1000/M1 short probe release libtest, including public seed, generated setup, complete output, original persistence and diagnostics; excludes Cargo/rustc. Not per-operation or simultaneous process-tree peak.':reviewScale?
        'Whole bounded review-scale release libtest, including public seed, generated setup, final samples, diagnostics and waited-child accounting; excludes Cargo/rustc. Not per-operation or simultaneous process-tree peak.':
        'Whole release libtest runtime across three scales, including setup, probes and waited-child accounting; excludes Cargo/rustc. Not per-operation or simultaneous process-tree peak.';
      summary.benchmark=rfCount?verifyNG003RFCountHistory(result,installed.binary,installed.binary_digest,installed.directory):
        rfFirst?verifyNG003RFFirstFeedback(result,installed.binary,installed.binary_digest,installed.directory):
        rfHistory?verifyNG003RFReviewHistory(result,installed.binary,installed.binary_digest,installed.directory):
        rfProbe?verifyNG003RFDeclarationProbe(result,installed.binary,installed.binary_digest,installed.directory):
        reviewScale?verifyNG003ReviewScale(result,installed.binary,installed.binary_digest,installed.directory):
          verifyNG003Benchmark(result,installed.binary,installed.binary_digest,mode);
      verifyInstalledBinary(installed.env);
      demand(fileHash(libtest.executable)===libtest.digest,'V04 libtest changed during execution');
      summary.pass=summary.benchmark.measurements_complete;
    } catch(error) {summary.error=String(error);process.exitCode=1;}
    finally {
      summary.elapsed_ms=performance.now()-started;summary.required_originals=[];
      try {
        summary.required_originals=benchmarkRequiredOriginals(directory,Boolean(standalone?.run));
        summary.required_originals=[...new Map([...summary.required_originals,...producerOriginals(prerequisite)]
          .map(row=>[row.path,row])).values()];
        summary.originals_complete=true;
      } catch(error) {
        summary.originals_error=String(error);summary.pass=false;process.exitCode=1;
      }
      bindStandaloneTerminal(standalone?.run,summary);
      save(path,summary);
    }
    const cargo_output_retirement=standalone?.run?finishStandaloneCargo(path,standalone.run):undefined;
    if(mode==='strict'&&!summary.pass) process.exitCode=1;
    console.log(JSON.stringify({profile:summary.profile,mode,pass:summary.pass,report:path,
      elapsed_ms:summary.elapsed_ms,scope:summary.scope,error:summary.error,cargo_output_retirement}));
    return summary;
}

export function runArchitecture(observed={}) {
    const profile='architecture';
    const output=observed.output??prepareRunnerOutput();
    const directory=observed.directory??producerDirectory(output.runRoot,'architecture-run-');
    const path=join(directory,'gate.json');
    const summary=withProducerReport(path,{schema_version:1,profile,base:null,run:directory,
      ...(observed.verdictOwner?{verdict_owner:observed.verdictOwner}:{}),
      memory:{available_bytes:freemem(),physical_bytes:totalmem()}},summary=>{
    summary.source=observed.source??sourceIdentity();
    const rules=json(join(ROOT,'architecture/rules.json'));
    demand(JSON.stringify(rules.compiler)===JSON.stringify(PIN),'rule compiler pin differs from qualified backend');
    const meta=observed.meta??metadata(summary,output.environment);validateInventory(inventory(meta),rules);
    const declarations=checkDeclarations({packages:meta.packages,...rules});
    demand(declarations.pass,`Cargo declaration policy: ${JSON.stringify(declarations.newViolations)}`);
    const tool=setup(output.buildRoot,summary,output.runRoot);
    summary.producer_reports.push(join(directory,'analysis.json'));
    const report=analyze(tool,rules,{directory,packages:meta.packages,source:summary.source,verdictOwner:observed.verdictOwner,commands:[['check','--workspace','--all-targets','--exclude','xtask'],['check','--workspace','--all-targets','--exclude','xtask','--release']]});
    const graph=projectGraph(report.results,rules,{nonce:report.nonce,source:report.source.digest,rulesDigest:report.rulesDigest});
    const policy=evaluateGraph({...graph,...rules});
    Object.assign(summary,{source:report.source,
      compiler:PIN,cargo_packages:report.cargo_packages,required_pairs:graph.required,analyzed_pairs:graph.analyzed_pairs,actual_invocations:graph.invocations,
      nodes:graph.nodes,edges:graph.edges,observations:graph.observations,declarations,policy,
      analysis_steps:report.steps,tool:report.tool,validation_steps:[],
      scope:'All declared product/harness compiler configurations and Cargo declarations; documentation snippets excluded.',
      target_dag_complete:policy.violations.length===0&&declarations.violations.length===0});
    demand(policy.pass,`new owner debt: ${JSON.stringify(policy.newViolations.slice(0,12))}`);

    const finalSource=sourceIdentity();
    demand(finalSource.digest===report.source.digest&&finalSource.commit===report.source.commit,
      'candidate source/HEAD changed during architecture');
    return summary;
    });
    console.log(JSON.stringify({profile,pass:true,target_dag_complete:summary.target_dag_complete,
      required_pairs:summary.required_pairs,analyzed_pairs:summary.analyzed_pairs,
      actual_invocations:summary.actual_invocations,current_debt:summary.policy.violations.length+summary.declarations.violations.length,
      elapsed_ms:summary.elapsed_ms,report:path,scope:summary.scope}));
    return summary;
}

export function verificationOptions(args) {
  const profile=args[0],options={profile,inspect:false};
  demand(['quick','affected','full'].includes(profile),'unknown verification profile');
  for(let i=1;i<args.length;i++) {
    const key=args[i];
    if(key==='--retain-architecture-analysis') {
      demand(!options.retainArchitectureAnalysis,'duplicate full architecture analysis selection');
      options.retainArchitectureAnalysis=true;
    } else if(key==='--inspect'||key==='--inspect-source') {
      demand(!options.inspect,'duplicate inspection mode');
      options.inspect=true;
      options.inspectSource=key==='--inspect-source';
    }
    else {
      const field={'--base':'base','--previous-report':'previousReport','--disposition':'disposition',
        '--scope-before':'scopeBefore','--scope-after':'scopeAfter'}[key];
      demand(field&&!options[field]&&args[i+1],'unknown or duplicate verification option');
      options[field]=args[++i];
    }
  }
  demand(profile!=='affected'||options.base,'affected requires --base <fixed-commit>');
  demand(Boolean(options.scopeBefore)===Boolean(options.scopeAfter),'scope signal needs both original revisions');
  return options;
}

// The normal coordinator calls this once, after repeat admission. This is a
// build observation for this source, never a reusable product/result cache.
export function prepareReferenceParser(compiler,source,directory) {
  const path=join(directory,'preparation.json');
  const prepared=withProducerReport(path,{kind:'reference-parser-prerequisite',source},report=>{
    const inputs=referenceParserInputs(),manifest=join(ROOT,'tools/reference-evidence/rust/Cargo.toml');
    const target=join(compiler.external,'reference-parser');assertRunnerBuildPath(target);mkdirSync(target,{recursive:true,mode:0o700});
    demand(realpathSync(target)===target,'shared parser target must not be redirected');
    const environment={...compiler.environment,CARGO_TARGET_DIR:target,CARGO_BUILD_BUILD_DIR:target};
    report.producer_reports.push(compiler.report);
    const metadata=JSON.parse(producerCommand(report,'cargo',['+'+PIN.release,'metadata',
      '--manifest-path',manifest,'--offline','--locked','--no-deps','--format-version','1'],{env:environment,echoStdout:false}).stdout);
    const packages=metadata.packages.filter(row=>row.name==='keelume-reference-evidence'&&
      row.manifest_path===manifest&&metadata.workspace_members.includes(row.id));
    demand(packages.length===1&&metadata.workspace_members.length===1,
      'shared parser must be the standalone reference package');
    const pkg=packages[0],binaryTarget=pkg.targets.find(row=>row.name==='keelume-reference-evidence'&&
      row.kind.length===1&&row.kind[0]==='bin');
    demand(binaryTarget?.src_path===join(ROOT,'tools/reference-evidence/rust/src/main.rs'),
      'shared parser executable source differs');
    const args=['+'+PIN.release,'build','--manifest-path',manifest,'--offline','--locked','--release',
      '--bin','keelume-reference-evidence','--target',PIN.host,'--message-format=json'];
    const build=producerCommand(report,'cargo',args,{env:environment,echoStdout:false,allowFailure:true,cargoOutputGeneration:compiler.build_generation});
    demand(build.status===0&&commandCompleted(build),'shared parser Cargo build failed');
    const messages=build.stdout.split('\n').filter(Boolean).map(line=>JSON.parse(line));
    const finished=messages.filter(row=>row.reason==='build-finished');
    const artifacts=messages.filter(row=>row.reason==='compiler-artifact'&&row.executable);
    demand(finished.length===1&&finished[0].success===true&&artifacts.length===1,
      'shared parser Cargo artifact is incomplete/ambiguous');
    const artifact=artifacts[0],binary=join(target,PIN.host,'release/keelume-reference-evidence');
    demand(artifact.package_id===pkg.id&&artifact.manifest_path===manifest&&
      artifact.target.name===binaryTarget.name&&artifact.target.src_path===binaryTarget.src_path&&
      JSON.stringify(artifact.target.kind)===JSON.stringify(binaryTarget.kind)&&
      artifact.profile.test===false&&artifact.profile.debug_assertions===false&&artifact.profile.opt_level==='3'&&
      artifact.executable===binary&&realpathSync(binary)===binary,'shared parser artifact identity/profile differs');
    const after=sourceIdentity();
    demand(source.commit===after.commit&&source.digest===after.digest&&
      JSON.stringify(referenceParserInputs())===JSON.stringify(inputs),'shared parser source changed during build');
    demand(fileHash(compiler.compiler.path)===compiler.compiler.digest,'shared parser compiler changed during build');
    const effective={...process.env,...environment};
    const receipt={schema_version:compiler.build_generation?2:1,kind:'reference-parser-build',source_root:ROOT,source,inputs,
      ...(compiler.build_generation?{build_generation:compiler.build_generation,output_root:compiler.outputRoot}:{}),
      lock_digest:inputs.find(row=>row.path.endsWith('/Cargo.lock')).digest,compiler:compiler.compiler,
      target,package:{id:pkg.id,name:pkg.name,version:pkg.version,manifest_path:pkg.manifest_path},artifact,binary,binary_digest:fileHash(binary),environment,
      environment_inputs:Object.fromEntries(Object.entries(effective).filter(([key])=>/^(CARGO_|RUST)/.test(key))
        .sort(([a],[b])=>a.localeCompare(b)).map(([key,value])=>[key,value===null?null:hash(value)])),
      build:{...build,stdout:undefined,stderr:undefined}};
    const receiptPath=join(directory,'build-receipt.json'),receiptDigest=publishBuildReceipt(receiptPath,receipt);
    report.original_paths.push(receiptPath);
    return {...receipt,receipt:receiptPath,receipt_digest:receiptDigest};
  });
  return {...prepared,report:path,required_originals:producerOriginals(path)};
}

function nextestRunArguments(parser,cargoArgs,selected,log,context=null,inputClaimFd=null,parserInputs=null) {
  return invokeNextestParser(parser,'run_plan',{cargo_args:cargoArgs,
    selected:selected.map(({binary_id,name})=>({binary_id,name}))},[],{log,context,inputClaimFd,parserInputs}).argv;
}

function parseNextestRun(parser,result,selection,inventory,log,context=null,inputClaimFd=null,parserInputs=null) {
  const selected=validateNextestSelection(selection,inventory);
  demand(commandCompleted(result),'nextest execution capture incomplete');
  demand(Buffer.isBuffer(result.stdout)&&Buffer.isBuffer(result.stderr),'nextest result must retain original bytes');
  const parsed=invokeNextestParser(parser,'results',{
    selected:selected.map(({binary_id,name})=>({binary_id,name})),argv:result.args,
    termination:{exit_code:result.status,signal:result.signal??null,error:result.error??null}},[
    {role:'list',bytes:inventory.raw},{role:'stdout',bytes:result.stdout},{role:'stderr',bytes:result.stderr}],{log,context,inputClaimFd,parserInputs});
  return bindNextestResults(parsed,selection,inventory);
}

function nextestCargoArguments(plan,rules) {
  if(plan.witnesses.some(w=>w.kind==='all_debug_tests'))return ['--workspace','--all-targets'];
  const targets=[...new Set(plan.witnesses.filter(w=>w.kind==='nextest').map(w=>w.target))]
    .map(id=>rules.targets.find(t=>t.id===id));
  const args=[...new Set(targets.map(t=>t.package))].sort().flatMap(p=>['-p',p]);
  if(targets.some(t=>t.kind==='lib'))args.push('--lib');
  if(targets.some(t=>t.kind==='bin'))args.push('--bins');
  for(const name of [...new Set(targets.filter(t=>t.kind==='test').map(t=>t.name))].sort())
    args.push('--test',name);
  return args;
}

export function runVerificationProfile(options) {
  const started=performance.now(),base=options.base??execute('git',['rev-parse','HEAD']).stdout.trim();
  const rules=json(join(ROOT,'architecture/rules.json'));
  demand(JSON.stringify(rules.compiler)===JSON.stringify(PIN),'verification rule compiler pin mismatch');
  const mapping=json(join(ROOT,'tools/architecture/verification.json'));
  // Read-only impact can return without preparing any output. The one formal
  // source snapshot for execution is taken after private output is ready.
  const initial=verificationChanges(base);
  let plan=planVerification(mapping,rules,{profile:options.profile,changes:initial.changes});
  if(options.inspect||['no_changes','provenance_only'].includes(plan.status)) {
    const selectionOnly=options.inspect&&!options.inspectSource;
    const source=selectionOnly?null:sourceIdentity();
    const head=source?.commit??execute('git',['rev-parse','HEAD']).stdout.trim();
    demand(head===initial.head,'HEAD changed during impact inspection');
    const report={schema_version:selectionOnly?2:1,kind:'impact-inspection',base,
      ...(selectionOnly?{head,source_identity:'not_acquired'}:{source}),
      diff_digest:initial.diff_digest,plan,status:plan.status,pass:false,execution:'not_run',
      limits:[...plan.limits,plan.status==='provenance_only'
        ?'Governance source roles only; no product verification was executed.'
        :'Witness selection only; actual test inventory, prerequisites and completion are not yet verified.']};
    console.log(JSON.stringify(report));return report;
  }
  const output=prepareRunnerOutput(),facts=verificationInputs(base);
  plan=planVerification(mapping,rules,{profile:options.profile,changes:facts.changes});
  const {buildRoot,runRoot}=output;
  const runs=join(runRoot,'verification-runs');assertRunnerRunPath(runs);
  mkdirSync(runs,{recursive:true,mode:0o700});assertRunnerRunPath(runs);
  const directory=mkdtempSync(join(runs,'run-'));assertRunnerRunPath(directory);
  const path=join(directory,'verification.json');
  const {source:observedSource,...diff}=facts;
  const report={schema_version:3,kind:'verification-run',output,base,source:observedSource,diff,
    started_at_ms:Date.now(),execution_started:false,
    plan,pass:false,status:'preparing',steps:[],results:[],command_costs:[],dependencies:[],dependency_inventory_version:1,
    producer_reports:[],producer_inventory_version:1,costs:{setup_ms:null,build_list_ms:null,
      execution_ms:null,total_ms:null,agent_reasoning_ms:null,host_wait_ms:null,governance_ms:null},
    limits:[...plan.limits,'Unmanaged shell activity, strategy value and assertion semantics are not observed.']};
  const reportFd=openSync(path,constants.O_RDWR|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  const reportStamp=fstatSync(reportFd,{bigint:true});
  let owner=null,inputClaimFd=null,parserInputs=null,fixedDigest=null;
  const persist=(terminal=false)=>{
    const bytes=Buffer.from(JSON.stringify(report,null,2)+'\n');
    if(terminal&&owner) {
      fixedDigest=hash(bytes);
      bindRunOutcome(owner.fd,owner.reference,fixedDigest);
    }
    let written=0;
    while(written<bytes.length) {
      const count=writeSync(reportFd,bytes,written,bytes.length-written,written);
      demand(count>0,'verification report write made no progress');written+=count;
    }
    ftruncateSync(reportFd,bytes.length);
    if(terminal)fsyncSync(reportFd);
  };
  const producerPath=(prefix,name)=>{
    const path=join(producerDirectory(runRoot,prefix),name);
    report.producer_reports.push(path);persist();return path;
  };
  const step=(name,program,args,env={},options={})=>{
    const result=execute(program,args,{...options,env,log:join(directory,name),inputClaimFd,allowFailure:true,
      context:{run:path,source:facts.source.digest,tools:report.basis?.inputs.tools??null,
        selection:report.selection?verificationDigest(report.selection):null}});
    report.steps.push({...result,stdout:undefined,stderr:undefined,log:join(directory,name)});
    persist();demand(result.status===0&&commandCompleted(result),name+' failed; original output: '+directory);
    return result;
  };
  let prior=[];
  try {
    persist();
    if(process.platform==='darwin') {
      owner=createRunGeneration(join(directory,'retention.control'));
      const claim=acquireRunGeneration(owner.reference);
      demand(claim.status==='acquired','new profile input generation is unavailable');
      inputClaimFd=claim.fd;
      report.input_generation={...owner.reference,result_file:{device:String(reportStamp.dev),inode:String(reportStamp.ino)}};
    } else {
      report.input_retirement_hold='This platform has no qualified cross-process input claim.';
    }
    const needsTests=plan.witnesses.some(w=>w.kind!=='command');
    const needsNextest=needsTests||plan.witnesses.some(w=>['reference-rust-contracts','node'].includes(w.command));
    const needsParser=needsNextest;
    const prerequisites=[...new Set(plan.witnesses.flatMap(w=>w.prerequisites))];
    const compiler=needsParser||prerequisites.some(p=>['compiler','installed'].includes(p))
      ?prepareProductCompiler(buildRoot,producerPath('product-compiler-','compiler.json'),runRoot):null;
    if(compiler&&needsParser&&report.input_generation)
      Object.assign(compiler.environment,privateIncrementalDefault(ROOT,process.env,output.kind));
    let installed=null,environment=compiler?.environment??output.environment;
    report.compiler=compiler;
    let nextest=null,tests=[],cargoArgs=[],cargoMetadata=null,nextestInventory=null,parser=null;
    let nextestBinaryInput;
    const binaryMetadataPath=name=>report.input_generation?'/dev/stdin':join(directory,name+'.stdout');
    const listBuild=(name,args,env,debug=null)=>{
      if(!report.input_generation){step(name,nextest,args,env,{echoStdout:false});return undefined;}
      const command=step(name,nextest,[...args,...(debug?.config??[]),'--cargo-message-format','json'],env,{raw:true,echoStdout:false,cargoOutputGeneration:report.build_generation,cargoDebugTargets:debug?.targets});
      const {summary,artifacts,input}=nextestBuildMessages(command.stdout);
      (report.cargo_build_emissions??=[]).push({command:name,original:join(directory,name+'.stdout'),
        original_digest:hash(command.stdout),summary,artifacts});
      return input;
    };
    if(needsNextest) {
      demand(isAbsolute(process.env.KEELUME_NEXTEST??''),'KEELUME_NEXTEST must name the installed absolute nextest 0.9.140 executable');
      nextest=realpathSync(process.env.KEELUME_NEXTEST);
      const version=step('nextest-version',nextest,['nextest','--version'],environment);
      demand(/^cargo-nextest 0\.9\.140(?:\s|$)/.test(version.stdout),'requires nextest 0.9.140');
      report.nextest={path:nextest,digest:fileHash(nextest),version:version.stdout};
      if(needsTests)cargoArgs=nextestCargoArguments(plan,rules);
    }
    report.tool_inputs={node:{version:process.version,digest:fileHash(process.execPath)},
      platform:process.platform,arch:process.arch,compiler:compiler?.compiler??null,
      nextest:report.nextest?{digest:report.nextest.digest,version:report.nextest.version}:null,
      rules:verificationDigest(rules),
      reference_parser:needsParser?referenceParserInputs():null,
      environment:Object.fromEntries(Object.entries({...process.env,...environment})
        .filter(([key])=>/^(CARGO_|RUST|KEELUME_|NEXTEST_)/.test(key)&&
          !key.startsWith('KEELUME_V01_'))
        .sort(([a],[b])=>a.localeCompare(b)).map(([key,value])=>[key,value===null?null:hash(value)]))};
    const tools=verificationDigest(report.tool_inputs);
    report.basis=verificationBasis(facts.source.digest,plan.effective_profile,tools);
    prior=observeVerificationReports(runs,options.previousReport,{inspectRaw:false,advanceRetirement:true}).filter(row=>row.path!==path);
    if(options.previousReport)demand(prior.some(row=>row.path===realpathSync(options.previousReport)&&row.verified),
      'explicit prior report has no intact tool-confirmed comparable result');
    report.prior_reports=prior.map(({path,digest,bytes,verified,result_status,raw_availability,parser_input_retirement,cargo_output_retirement,architecture_fact_retirement,build_transfer,reason})=>
      ({path,digest,bytes,verified,result_status,raw_availability,parser_input_retirement,cargo_output_retirement,architecture_fact_retirement,build_transfer,reason}));
    report.history_observation={reports:prior.length,report_bytes:prior.reduce((sum,row)=>sum+(row.bytes??0),0),
      raw_checked:false,scope:'Retained report bytes in this selected run root plus the explicit prior; no raw scan for repeat admission.'};
    report.repeat=assessVerificationRepeat(report.basis,prior,options.disposition?json(options.disposition):null,report.source.commit);
    report.scope_signal=scopeRevisionSignal(options.scopeBefore?observeScopeRevision(options.scopeBefore):null,
      options.scopeAfter?observeScopeRevision(options.scopeAfter):null);
    persist();
    if(!report.repeat.allowed) {
      report.status='refused';
      throw Error('repeat_requires_disposition: use the retained trigger and basis digests with a concrete reproduction, sampling or diagnostic question/next step');
    }
    if(report.repeat.rework_signal) {
      const signal=report.repeat.rework_signal;
      console.error(JSON.stringify({kind:signal.kind,signal_id:signal.signal_id,operation:signal.operation,
        decision:signal.decision,disposition:report.repeat.disposition.purpose}));
    }
    // Admission precedes installed builds, list/build, tests and benchmarks.
    // Saving/inspection/lifecycle operations never enter this managed-run gate.
    if(compiler&&needsParser&&report.input_generation) {
      const selected=selectBuildGeneration(compiler.external,report.input_generation,
        prior.filter(old=>dirname(dirname(old.path))===runs).toReversed());
      report.build_generation=selected.reference;
      report.previous_build_result=selected.previous_result;
      if(selected.retained.length)report.build_retention_holds=selected.retained;
      compiler.external=selected.reference.target;
      compiler.environment={...compiler.environment,CARGO_TARGET_DIR:compiler.external,CARGO_BUILD_BUILD_DIR:compiler.external};
      compiler.build_generation=selected.reference;
      environment=compiler.environment;
      persist();
    }
    if(report.input_generation&&(needsParser||!options.retainArchitectureAnalysis&&plan.witnesses.some(w=>w.command==='architecture'))) {
      parserInputs=createParserInputs(directory,report.input_generation);
      report.parser_inputs=parserInputs.meta;
    }
    if(needsParser) {
      const path=producerPath('reference-parser-','preparation.json');
      parser=prepareReferenceParser(compiler,facts.source,dirname(path));
      report.reference_parser={receipt:parser.receipt,digest:parser.receipt_digest,
        binary:parser.binary,binary_digest:parser.binary_digest,inputs:parser.inputs,cargo_outputs:parser.build?.cargo_outputs};
      report.dependencies.push(...parser.required_originals);
    }
    if(prerequisites.includes('installed')) {
      const path=producerPath('installed-pilot-','preparation.json');
      installed=prepareInstalledBinary(buildRoot,{compiler,source:facts.source,directory:dirname(path),runRoot});
    }
    environment=installed?.env??environment;
    report.installed=installed?{...installed,env:undefined}:null;
    if(installed)report.dependencies.push(...installed.required_originals);
    report.costs.setup_ms=performance.now()-started;
    report.execution_started=true;persist();
    const binding={source:facts.source.digest,tools,profile:plan.effective_profile};
    if(needsTests) {
      const begin=performance.now();
      const meta=step('cargo-metadata','cargo',['+'+PIN.release,'metadata','--offline','--locked',
        '--filter-platform',PIN.host,'--format-version','1'],environment,{echoStdout:false});
      cargoMetadata=JSON.parse(meta.stdout);
      const debug=report.build_generation?.retirement_version===1?nextestDebugPlan(cargoMetadata,cargoArgs,ROOT,process.env):null;
      cargoMetadata={...cargoMetadata,packages:cargoMetadata.packages.filter(p=>cargoMetadata.workspace_members.includes(p.id))};
      validateInventory(inventory(cargoMetadata),rules);
      const buildEnv=debug?.packRlibs?{...environment,
        RUSTC_WRAPPER:selectedRlibCompiler(dirname(report.build_generation.target),directory)}:environment;
      nextestBinaryInput=listBuild('nextest-binaries',['nextest','list','--offline','--locked',
        '--target',PIN.host,...cargoArgs,'--user-config-file','none','--profile','default',
        '--ignore-default-filter','--list-type','binaries-only','--message-format','json'],buildEnv,debug);
      const list=step('nextest-list',nextest,['nextest','list',
        '--binaries-metadata',binaryMetadataPath('nextest-binaries'),
        '--cargo-metadata',join(directory,'cargo-metadata.stdout'),
        '--user-config-file','none','--profile','default','--ignore-default-filter','--run-ignored','all',
        '--message-format','json'],environment,{raw:true,echoStdout:false,input:nextestBinaryInput});
      const required=plan.witnesses.some(w=>w.kind==='all_debug_tests')
        ?rules.targets.filter(t=>t.test).map(t=>t.id)
        :plan.witnesses.filter(w=>w.kind==='nextest').map(w=>w.target);
      const decoded=invokeNextestParser(parser,'inventory',{},[{role:'list',bytes:list.stdout}],
        {log:join(directory,'parser-inventory'),context:{run:path,binding},inputClaimFd,parserInputs});
      tests=validateNextestInventory(decoded,rules,required);
      const hashes=new Map();
      for(const row of tests) {
        demand(isAbsolute(row.binary_path)&&realpathSync(row.binary_path)===row.binary_path&&
          row.binary_path.startsWith(compiler.external+'/'),'nextest binary outside compiler-bound target');
        if(!hashes.has(row.binary_path))hashes.set(row.binary_path,fileHash(row.binary_path));
        row.binary=hashes.get(row.binary_path);
      }
      const binaries=[...new Map(tests.map(row=>[row.binary_id,{
        binary_id:row.binary_id,binary_path:row.binary_path,binary:row.binary}])).values()];
      nextestInventory={binding,raw:list.stdout,tests,binaries};
      report.nextest_inventory={binding,binaries,
        original:{path:join(directory,'nextest-list.stdout'),digest:hash(list.stdout)}};
      report.costs.build_list_ms=performance.now()-begin;
    }
    const selection=resolveVerification(plan,tests,binding);
    const before=sourceIdentity();
    demand(before.digest===facts.source.digest&&before.commit===facts.source.commit,'source drift before execution');
    report.selection=selection;delete report.plan;report.status='executing';persist();
    const executionStart=performance.now();
    const runCommand=work=>{
      const name=work.name,begin=performance.now();
      try {
      if(name==='documents') {
        const changed=plan.classifications
          .filter(row=>row.impact!=='provenance'&&row.path.endsWith('.md')).map(row=>row.path);
        // These paths belong to this project's designated fixed governor.
        const productChanges=changed.filter(path=>!path.startsWith('.cpb/'));
        const baseline=plan.effective_profile==='full'&&productChanges.length===0;
        const required=baseline?mapping.full_documents:[];
        demand(Array.isArray(required)&&(!baseline||required.length>0),
          'missing full documentation baseline declaration');
        // Unknown governance Markdown still receives its existing document
        // check. It cannot replace the required product baseline.
        const paths=[...new Set([...required,...changed])];
        demand(paths.length>0,'zero documentation witnesses');
        report.documents={
          selection:{
            kind:baseline?'full_baseline':'changed_documents',paths,
            reason:baseline
              ?'Full profile without changed product Markdown; check the required baseline and retain changed governance Markdown.'
              :'Check changed Markdown with its listed source role and checkout-local link targets; record external locators as unchecked.',
            inputs:paths.map(path=>({path,reasons:[
              ...(required.includes(path)?['full_documentation_baseline']:[]),
              ...(changed.includes(path)?[path.startsWith('.cpb/')
                ?'changed_governance_markdown':'changed_product_markdown']:[]),
            ]})),
          },
          scope:baseline
            ?'Declared full documentation baseline plus any listed changed governance Markdown.'
            :'Listed changed Markdown with product and governance source roles.',
        };
        const documents=verifyDocuments(paths);
        report.documents.rows=documents.rows;
        report.documents.limits=documents.limits;
        if(baseline)demand(required.every(path=>
          report.documents.rows.some(row=>row.path===path&&row.status==='checked')),
          'missing full documentation baseline file');
      }
      else if(name==='format')step('format','cargo',['+'+PIN.release,'fmt','--all','--check'],environment);
      else if(name==='node') {
        const files=readdirSync(join(ROOT,'tools/architecture'),{recursive:true})
          .filter(p=>p.endsWith('.test.mjs')).sort().map(p=>join('tools/architecture',p));
        demand(files.length>0,'zero direct tool test files');
        const r=step('node','node',['--test',...files],{...environment,
          KEELUME_REFERENCE_PARSER_RECEIPT:parser.receipt,
          KEELUME_REFERENCE_PARSER_RECEIPT_SHA256:parser.receipt_digest});
        demand(/^# tests [1-9]\d*$/m.test(r.stdout)&&/^# fail 0$/m.test(r.stdout)&&
          /^# cancelled 0$/m.test(r.stdout)&&/^# skipped 0$/m.test(r.stdout),'incomplete direct tool tests');
      } else if(name==='reference-rust-contracts') {
        const manifest=join(ROOT,'tools/reference-evidence/rust/Cargo.toml'),env=parser.environment;
        const meta=step('reference-contract-metadata','cargo',['+'+PIN.release,'metadata','--manifest-path',manifest,
          '--offline','--locked','--format-version','1'],env,{echoStdout:false});
        demand(JSON.parse(meta.stdout).workspace_members.length===1,'reference contracts workspace differs');
        const referenceBinaryInput=listBuild('reference-contract-binaries',['nextest','list','--manifest-path',manifest,
          '--offline','--locked','--target',PIN.host,'--test','contract','--user-config-file','none',
          '--profile','default','--ignore-default-filter','--list-type','binaries-only','--message-format','json'],env);
        const inputs=['--binaries-metadata',binaryMetadataPath('reference-contract-binaries'),
          '--cargo-metadata',join(directory,'reference-contract-metadata.stdout')];
        const listed=step('reference-contract-list',nextest,['nextest','list',...inputs,
          '--user-config-file','none','--profile','default','--ignore-default-filter','--run-ignored','all',
          '--message-format','json'],env,{raw:true,echoStdout:false,input:referenceBinaryInput});
        const target='keelume-reference-evidence/test/contract';
        const decoded=invokeNextestParser(parser,'inventory',{},[{role:'list',bytes:listed.stdout}],
          {log:join(directory,'reference-contract-inventory'),context:{run:path,binding},inputClaimFd,parserInputs});
        const tests=validateNextestInventory(decoded,{targets:[{id:target}]},[target]);
        for(const row of tests) {
          demand(isAbsolute(row.binary_path)&&realpathSync(row.binary_path)===row.binary_path&&
            row.binary_path.startsWith(parser.target+'/'),'reference contract binary outside selected target');
          row.binary=fileHash(row.binary_path);
        }
        const selection=resolveVerification({status:'selected',witnesses:[{id:'reference-rust-contracts',
          kind:'nextest',target,configuration:target+'/test/debug',prerequisites:[],reasons:['standalone-package']} ]},tests,binding);
        const inventory={binding,raw:listed.stdout,tests,binaries:[...new Map(tests.map(row=>[row.binary_id,{
          binary_id:row.binary_id,binary_path:row.binary_path,binary:row.binary}])).values()]};
        verifyTestBinaries(tests);
        const args=nextestRunArguments(parser,inputs,selection.executions,join(directory,'reference-contract-plan'),{run:path,binding,selection:verificationDigest(selection)},inputClaimFd,parserInputs);
        const result=execute(nextest,args,{env:{...env,NEXTEST_EXPERIMENTAL_LIBTEST_JSON:'1'},raw:true,
          log:join(directory,'reference-contract-run'),input:referenceBinaryInput,inputClaimFd,allowFailure:true,context:{run:path,binding,selection:verificationDigest(selection)}});
        report.steps.push({...result,stdout:undefined,stderr:undefined,log:join(directory,'reference-contract-run')});
        const results=parseNextestRun(parser,result,selection,inventory,join(directory,'reference-contract-results'),{run:path,binding,selection:verificationDigest(selection)},inputClaimFd,parserInputs);
        report.reference_contracts={selection,results,completion:verifyExecutionResults(selection,results,{
          source_before:binding.source,source_after:sourceIdentity().digest,
          process_failed:result.status!==0||!commandCompleted(result)})};
        verifyTestBinaries(tests);
        demand(fileHash(nextest)===report.nextest.digest,'nextest changed during reference contracts');
        demand(report.reference_contracts.completion.pass,'standalone reference contracts incomplete/failed');
      } else if(name==='architecture') {
        const producer=producerPath('architecture-run-','gate.json');
        const verdictOwner=parserInputs&&!options.retainArchitectureAnalysis?report.input_generation:undefined;
        if(verdictOwner) {
          report.architecture_verdict={gate:producer,analysis:join(dirname(producer),'analysis.json')};
          persist();
        }
        const observed=runArchitecture({source:facts.source,meta:cargoMetadata,directory:dirname(producer),output,verdictOwner});
        const path=join(observed.run,'gate.json'),digest=fileHash(path);
        report.architecture={path,digest,pass:observed.pass,required_pairs:observed.required_pairs,
          inputs:verdictOwner?'managed_verdict':options.retainArchitectureAnalysis?'explicit_full_analysis':'retained_full_analysis',
          analyzed_pairs:observed.analyzed_pairs,elapsed_ms:observed.elapsed_ms};
        report.dependencies.push({path,digest},...observed.required_originals);
      }
      else if(name==='clippy') {
        for(const [index,args] of [
          ['clippy','--workspace','--all-targets','--offline','--locked','--','-D','clippy::correctness','-D','clippy::suspicious'],
          ['clippy','-p','keelume-model','-p','keelume-engine','--lib','--offline','--locked','--','-D','clippy::disallowed_methods'],
        ].entries())step('clippy-'+index,'cargo',['+'+PIN.release,...args],pureCoreClippyEnvironment(environment));
      } else if(name==='compiler-fixtures'||name==='pure-api') {
        const script=name==='compiler-fixtures'?'tools/architecture/fixtures.mjs':'tools/architecture/fixtures/pure-api.mjs';
        const path=producerPath(name+'-','summary.json');
        step(name,'node',[script,'--report',path],environment);
      }
      else if(name==='rustdoc') {
        const args=['+'+PIN.release,'test','--workspace','--doc','--offline','--locked'];
        const expected=decodeRustdocList(step('rustdoc-list','cargo',[...args,'--','--list','--format','pretty'],environment));
        report.rustdoc=verifyRustdocResults(step(name,'cargo',[...args,'--','--format','pretty'],environment),expected);
      }
      else if(name==='release-store')report.release_store=verifyReleaseStoreWitness(
        step(name,'cargo',['+'+PIN.release,...releaseStoreWitnessCommand(rules)],environment));
      else if(name==='benchmark') {
        const observed=runBenchmark('strict',installed,'ng003','public-history',{reference:report.build_generation,readerFd:inputClaimFd});
        const path=join(installed.directory,'benchmark-summary.json'),digest=fileHash(path);
        report.benchmark={path,digest,pass:observed.pass,mode:observed.mode,elapsed_ms:observed.elapsed_ms};
        report.dependencies.push({path,digest},...observed.required_originals);
        demand(report.benchmark.pass,'public benchmark incomplete; see retained benchmark report');
      } else throw Error('unknown verification command '+name);
      report.results.push({identity:work.identity,status:'passed'});
      } finally {report.command_costs.push({identity:work.identity,name,elapsed_ms:performance.now()-begin,
        scope:'command including its own setup/fixture; not separately attributed'});persist();}
    }
    const commandOrder=['documents','format','reference-rust-contracts','node','clippy','architecture','compiler-fixtures','pure-api','rustdoc','release-store','benchmark'];
    const commands=selection.executions.filter(row=>row.kind==='command')
      .sort((a,b)=>commandOrder.indexOf(a.name)-commandOrder.indexOf(b.name));
    for(const work of commands.filter(row=>!['release-store','benchmark'].includes(row.name)))runCommand(work);
    const selected=selection.executions.filter(row=>row.kind==='test');
    if(selected.length) {
      report.binary_checks={before:verifyTestBinaries(selected)};
      validateNextestSelection(selection,nextestInventory);
      const args=nextestRunArguments(parser,[
        '--binaries-metadata',binaryMetadataPath('nextest-binaries'),
        '--cargo-metadata',join(directory,'cargo-metadata.stdout')],selected,join(directory,'parser-run-plan'),{run:path,binding,selection:verificationDigest(selection)},inputClaimFd,parserInputs);
      const result=execute(nextest,args,{
        env:{...environment,NEXTEST_EXPERIMENTAL_LIBTEST_JSON:'1'},raw:true,
        log:join(directory,'nextest-run'),input:nextestBinaryInput,inputClaimFd,allowFailure:true,context:{run:path,binding,selection:verificationDigest(selection)}});
      report.steps.push({...result,stdout:undefined,stderr:undefined,log:join(directory,'nextest-run')});persist();
      report.results.push(...parseNextestRun(parser,result,selection,nextestInventory,join(directory,'parser-results'),{run:path,binding,selection:verificationDigest(selection)},inputClaimFd,parserInputs));
      demand(result.status===0&&commandCompleted(result),'nextest execution failed');
      report.binary_checks.after=verifyTestBinaries(selected);
      demand(fileHash(nextest)===report.nextest.digest,'nextest changed during execution');
    }
    for(const work of commands.filter(row=>['release-store','benchmark'].includes(row.name)))runCommand(work);
    report.costs.execution_ms=performance.now()-executionStart;
    if(installed)verifyInstalledBinary(installed.env);
    if(compiler)demand(fileHash(compiler.compiler.path)===compiler.compiler.digest,'compiler changed during execution');
    const after=sourceIdentity();
    report.final_source={commit:after.commit,digest:after.digest};
    report.completion=verifyExecutionResults(selection,report.results,{
      source_before:facts.source.digest,source_after:after.digest});
    demand(after.commit===facts.source.commit&&report.completion.pass,'source/completion mismatch');
    report.pass=true;report.status='completed';
  } catch(error) {report.error=String(error);if(report.status!=='refused')report.status='failed';}
  finally {
    try {
    report.producer_errors=[];
    for(const path of report.producer_reports) {
      try {report.dependencies.push(...producerOriginals(path));}
      catch(error) {
        report.producer_errors.push({path,error:String(error)});
        try {report.dependencies.push(...artifactReferences([path]));} catch { /* The missing path stays explicit above. */ }
      }
    }
    if(report.producer_errors.length){report.pass=false;report.status='failed';}
    report.costs.total_ms=performance.now()-started;
    report.cost_comparison=report.basis?verificationCostComparison(report.basis,report,
      prior.find(row=>row.digest===report.repeat?.trigger?.digest)):{status:'unknown',delta_ms:null};
    report.dependencies=[...new Map(report.dependencies.map(row=>[row.path,row])).values()];
    report.raw_artifacts=verificationRawArtifacts(directory,[report.input_generation?.path,report.parser_inputs?.path,
      report.build_generation?.stage?join(directory,'cargo-release'):undefined]);
    report.retention=classifyVerificationRetention([...report.raw_artifacts,...report.dependencies].map(raw=>({...raw,exists:true,
      live_claims:['this-run-observation'],dependencies_complete:false,in_use:null,irreplaceable:true})));
    report.retention_limits=['This is not deletion authorization or a complete external Evidence dependency scan.',
      'This tool-confirmed result remains historical when raw retires; current build/adapter/Evidence uses still require their bound originals.'];
    report.deduplication=report.selection?{scheduled:report.selection.scheduled_count,
      unique:report.selection.unique_execution_count,
      merged:report.selection.scheduled_count-report.selection.unique_execution_count,
      prerequisites:report.selection.prerequisites,scope:'Same-run equivalent work only; no cross-run result reuse.'}:null;
    report.result_record=verificationOutcomeRecord(report);
    persist(true);
    } finally {
      if(parserInputs)closeSync(parserInputs.fd);
      if(inputClaimFd!==null)closeSync(inputClaimFd);
      if(owner)closeSync(owner.fd);
      closeSync(reportFd);
    }
  }
  let parserInputRetirement=null;
  if(report.parser_inputs) {
    try {parserInputRetirement=retirePublishedParserInputs(path,fixedDigest);}
    catch(error){parserInputRetirement={status:'held',reason:String(error),next:'ordinary reopening of this original'};}
  }
  let cargoOutputRetirement;
  if(report.build_generation?.retirement_version===1&&report.parser_inputs){
    try{cargoOutputRetirement=retireCargoOutputs(path,fixedDigest);}
    catch(error){cargoOutputRetirement={status:'held',reason:String(error),next:'ordinary reopen of this original'};}
  }
  let rework;
  try {rework=publishVerificationRework(path,report,fixedDigest);}
  catch(error) {rework={status:'unavailable',reason:String(error)};}
  const architectureFacts=report.architecture_verdict?retireArchitectureFacts(path,fixedDigest):undefined;
  console.log(JSON.stringify({profile:options.profile,effective_profile:plan.effective_profile,parser_input_retirement:parserInputRetirement,cargo_output_retirement:cargoOutputRetirement,architecture_fact_retirement:architectureFacts,
    pass:report.pass,status:report.status,report:path,costs:report.costs,error:report.error,repeat:report.repeat,rework}));
  return report;
}

if(process.argv[1]&&realpathSync(process.argv[1])===realpathSync(fileURLToPath(import.meta.url))) {
  const args=process.argv.slice(2);
  try {
    if(args[0]==='close-standalone-diagnosis'){
      demand(args.length===3,'standalone diagnosis needs the original terminal path and digest');
      console.log(JSON.stringify(closeStandaloneCargo(args[1],args[2])));
    } else if(args[0]==='retain-native-source'||args[0]==='release-native-source') {
      demand(args.length===7,args[0]+' needs an absolute verification.json, report SHA-256, absolute native stream, stream SHA-256, receiving owner and release condition');
      const outcome=changeNativeSource(...args);
      console.log(JSON.stringify(outcome));
      if(outcome.status==='held')process.exitCode=1;
    } else if(args[0]==='close-parser-diagnosis') {
      demand(args.length===3,'usage: node tools/architecture/check.mjs close-parser-diagnosis <absolute verification.json> <sha256>');
      const outcome=retirePublishedParserInputs(args[1],args[2],{closedDiagnosis:args[2]});
      const cargo=outcome.status==='retired'?retireCargoOutputs(args[1],args[2]):undefined;
      const facts=outcome.status==='retired'?retireArchitectureFacts(args[1],args[2]):undefined;
      console.log(JSON.stringify({...outcome,...(cargo?{cargo_output_retirement:cargo}:{}),...(facts?{architecture_fact_retirement:facts}:{})}));
    } else if(args[0]==='validate-facts') {
      demand(args.length===2,'validate-facts needs one path');parseFacts(args[1]);console.log('fixture facts complete');
    } else if(args[0]==='validate-fixture') {
      demand(args.length===2,'validate-fixture needs one payload');const input=json(args[1]);
      const graph=projectGraph(input.results,input.rules,input.binding);
      const result=evaluateGraph({...graph,...input.rules});
      console.log(JSON.stringify({fixture:true,...result}));process.exitCode=result.pass?0:1;
    } else if(args[0]==='benchmark') {
      const {mode,suite,workload}=benchmarkOptions(args.slice(1));
      runBenchmark(mode,null,suite,workload);
    } else {
      demand(args[0]==='check','usage: cargo xtask check architecture|quick|affected|full [--base SHA] [--inspect|--inspect-source]');
      if(args[1]==='architecture') {demand(args.length===2,'unexpected architecture options');runArchitecture();}
      else {
        const report=runVerificationProfile(verificationOptions(args.slice(1)));
        if(report.kind==='verification-run'&&!report.pass)process.exitCode=1;
      }
    }
  } catch(error) {console.error(error.stack||error.message);process.exitCode=1;}
}
