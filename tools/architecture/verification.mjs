// Pure project verification decisions. I/O belongs to runner.mjs; domain
// authority and architecture policy are deliberately not implemented here.
import {createHash} from 'node:crypto';

const requireFact=(condition,message)=>{if(!condition)throw Error(`verification incomplete: ${message}`);};
const unique=values=>[...new Set(values)].sort();
const commands=new Set(['documents','format','node','architecture','clippy','compiler-fixtures',
  'pure-api','rustdoc','release-store','benchmark','reference-rust-contracts']);
const prerequisites=new Set(['compiler','installed']);
const nonempty=value=>typeof value==='string'&&value.trim().length>0;
const relativePath=value=>nonempty(value)&&!value.startsWith('/')&&
  !value.includes('\0')&&!value.split('/').some(part=>['','..','.'].includes(part));
const canonical=value=>JSON.stringify(value,(_,v)=>v&&typeof v==='object'&&!Array.isArray(v)
  ?Object.fromEntries(Object.keys(v).sort().map(k=>[k,v[k]])):v);
export const verificationDigest=value=>createHash('sha256').update(canonical(value)).digest('hex');

// git diff --name-status -z, not whitespace splitting or a filename heuristic.
export function parseNameStatus(output) {
  if(output==='')return [];
  requireFact(output.endsWith('\0'),'truncated Git name-status output');
  const fields=output.slice(0,-1).split('\0'),changes=[];
  while(fields.length) {
    const status=fields.shift();
    requireFact(/^(A|D|M|T|U|R\d{1,3}|C\d{1,3})$/.test(status),'unknown Git change status');
    const paths=fields.splice(0,/^[RC]/.test(status)?2:1);
    requireFact(paths.length===(/^[RC]/.test(status)?2:1)&&paths.every(relativePath),
      'missing or invalid Git change path');
    changes.push({status,paths});
  }
  return changes;
}

function matches(path,rule) {
  const inPath=rule.kind==='file'?path===rule.path:path.startsWith(rule.path+'/');
  return inPath&&(rule.suffix===undefined||path.endsWith(rule.suffix));
}

// The maintained project is governed by the fixed governor's .cpb sources.
// Keelume product namespaces follow their separately declared contract.
// A source role for the explicitly audited consumers below, not a check that
// an event change is an append or that a revision is valid canonical authority.
function governanceProvenance(path,statuses) {
  const expected=path==='.cpb/events.jsonl'?'M':
    /^\.cpb\/(plans|tasks)\/[^/]+\/revisions\/[1-9][0-9]*\.md$/.test(path)?'A':null;
  return expected!==null&&statuses.length>0&&statuses.every(status=>status===expected);
}

export function validateVerificationMapping(mapping,rules) {
  requireFact(mapping?.schema_version===1&&Array.isArray(mapping.components)&&
    mapping.components.length>0&&Array.isArray(mapping.witnesses)&&mapping.witnesses.length>0,
  'missing mapping/components/witnesses');
  const components=new Map(),witnesses=new Map();
  const owners=new Set(rules.targets.flatMap(t=>(t.owners??[]).map(o=>o.id)));
  const targets=new Set(rules.targets.map(t=>t.id));
  const configurations=new Map(rules.configurations.map(c=>[c.id,c]));
  for(const witness of mapping.witnesses) {
    requireFact(nonempty(witness.id)&&!witnesses.has(witness.id),'duplicate/empty witness id');
    requireFact(['command','nextest','all_debug_tests'].includes(witness.kind),
      `unknown witness kind ${witness.id}`);
    if(witness.kind==='command')requireFact(commands.has(witness.command),'unknown command '+witness.id);
    if(witness.kind==='nextest') {
      const config=configurations.get(witness.configuration);
      requireFact(targets.has(witness.target)&&config?.target===witness.target&&config.test===true,
        `unknown/mismatched test configuration ${witness.id}`);
      requireFact(config.profile==='debug','release witnesses retain their dedicated verifier');
      requireFact(witness.name_prefix===undefined||nonempty(witness.name_prefix),
        `empty test selector ${witness.id}`);
    }
    requireFact(Array.isArray(witness.prerequisites)&&witness.prerequisites.every(p=>prerequisites.has(p)),
      `missing prerequisites declaration ${witness.id}`);
    witnesses.set(witness.id,witness);
  }
  for(const component of mapping.components) {
    requireFact(nonempty(component.id)&&!components.has(component.id),'duplicate/empty component id');
    requireFact(Array.isArray(component.paths)&&component.paths.length>0&&component.paths.every(rule=>
      ['file','directory'].includes(rule.kind)&&relativePath(rule.path)&&
      (rule.suffix===undefined||nonempty(rule.suffix))),`invalid paths ${component.id}`);
    requireFact(Array.isArray(component.owners)&&component.owners.every(owner=>owners.has(owner)),
      `unknown architecture owner ${component.id}`);
    requireFact(Array.isArray(component.consumers)&&component.consumers.every(nonempty),
      `missing consumers ${component.id}`);
    for(const profile of ['quick','affected'])requireFact(Array.isArray(component[profile])&&
      component[profile].every(id=>witnesses.has(id)),`unknown ${profile} witness ${component.id}`);
    requireFact(component.full===true||component.quick.length>0,`zero quick witnesses ${component.id}`);
    components.set(component.id,component);
  }
  for(const component of components.values())for(const consumer of component.consumers)
    requireFact(components.has(consumer),`dangling consumer ${component.id} -> ${consumer}`);
  const provenanceConsumers=mapping.governance_provenance_consumers;
  requireFact(provenanceConsumers===undefined||Array.isArray(provenanceConsumers)&&
    provenanceConsumers.length>0&&new Set(provenanceConsumers).size===provenanceConsumers.length&&
    provenanceConsumers.every(id=>components.has(id)),'invalid governance provenance consumers');
  const fullDocuments=mapping.full_documents;
  requireFact(fullDocuments===undefined||Array.isArray(fullDocuments)&&fullDocuments.length>0&&
    new Set(fullDocuments).size===fullDocuments.length&&
    fullDocuments.every(path=>relativePath(path)&&path.endsWith('.md')),
  'invalid full documentation baseline');
  requireFact(Array.isArray(mapping.full)&&mapping.full.length>0&&
    mapping.full.every(id=>witnesses.has(id)),'missing full verification witnesses');
  return {components,witnesses,provenanceConsumers:new Set(provenanceConsumers??[])};
}

// Both inspection and execution consume this exact plan. A declared consumer
// is coverage information, never an automatically authorized file modification.
export function planVerification(mapping,rules,{profile,changes,allowed_paths=null}) {
  requireFact(['quick','affected','full'].includes(profile),'unknown verification profile');
  requireFact(Array.isArray(changes)&&changes.every(c=>Array.isArray(c.paths)&&c.paths.length>0&&
    c.paths.every(relativePath)),'invalid change facts');
  requireFact(allowed_paths===null||Array.isArray(allowed_paths)&&allowed_paths.every(relativePath),
    'invalid supplied scope');
  const {components,witnesses,provenanceConsumers}=validateVerificationMapping(mapping,rules);
  const changed=new Map();
  for(const change of changes)for(const path of change.paths) {
    const statuses=changed.get(path)??new Set();
    // Missing status remains explicit and cannot qualify as provenance.
    statuses.add(change.status??null);changed.set(path,statuses);
  }
  const paths=[...changed.keys()].sort();
  const sources=paths.map(path=>{
    const statuses=[...changed.get(path)].sort();
    const hit=[...components.values()].filter(c=>c.paths.some(rule=>matches(path,rule)));
    return {path,statuses,components:hit.map(c=>c.id).sort(),owners:unique(hit.flatMap(c=>c.owners)),
      scope:allowed_paths===null?'not_supplied':allowed_paths.includes(path)?'in_scope':'outside_scope',
      impact:hit.length?'declared':'unknown',implementation:'not_assessed',evidence:'not_assessed',
      governance:path==='.cpb'||path.startsWith('.cpb/'),
      provenance_candidate:governanceProvenance(path,statuses)};
  });
  const compatibleConsumer=(id,seen=new Set())=>{
    const component=components.get(id);
    if(!provenanceConsumers.has(id)||component.full)return false;
    if(seen.has(id))return true;
    seen.add(id);
    return component.consumers.every(consumer=>compatibleConsumer(consumer,seen));
  };
  // Unknown mixed consumers and any product/provenance overlap keep full.
  // A later consumer added to an audited component must itself be audited.
  const compatible=provenanceConsumers.size>0&&sources.every(row=>row.governance
    ?row.provenance_candidate&&row.components.length===0
    :row.components.length>0&&row.components.every(id=>compatibleConsumer(id)));
  const classifications=sources.map(({governance,provenance_candidate,...row})=>({
    ...row,impact:governance
      ?compatible&&provenance_candidate?'provenance':'unknown'
      :row.impact,
  }));
  const escalations=classifications.flatMap(row=>row.impact==='unknown'
    ?[{path:row.path,reason:'unknown_impact'}]
    :row.components.filter(id=>components.get(id).full).map(component=>
      ({path:row.path,component,reason:'declared_shared_input'})));
  const effective_profile=escalations.length?'full':profile;
  const selected=new Map(),visited=new Set();
  const add=(id,reason)=>{
    const row=selected.get(id)??{...witnesses.get(id),reasons:[]};
    row.reasons=unique([...row.reasons,reason]);selected.set(id,row);
  };
  const visit=(id,reason)=>{
    const component=components.get(id);
    for(const witness of unique([...component.quick,...(effective_profile==='quick'?[]:component.affected)]))
      add(witness,reason);
    if(visited.has(id))return;
    visited.add(id);
    if(effective_profile==='quick')return;
    for(const consumer of component.consumers)visit(consumer,`consumer:${id}->${consumer}`);
  };
  for(const row of classifications)for(const id of row.components)visit(id,`changed:${row.path}:${id}`);
  if(effective_profile==='full')for(const id of mapping.full)add(id,'complete_profile');
  const status=paths.length===0&&profile!=='full'?'no_changes':
    profile!=='full'&&classifications.every(row=>row.impact==='provenance')?'provenance_only':'selected';
  requireFact(status!=='selected'||selected.size>0,'changed input has zero required witnesses');
  return {schema_version:1,requested_profile:profile,effective_profile,status,classifications,escalations,
    mapping_digest:verificationDigest(mapping),impact_components:[...visited].sort().map(id=>({
      id,owners:components.get(id).owners,implementation:'not_assessed',evidence:'not_assessed'})),
    witnesses:[...selected.values()].sort((a,b)=>a.id.localeCompare(b.id)),
    limits:['Declared impact is not a proof of all dynamic callers.',
      'Governance provenance is a path/status role for audited consumers, not append validity or canonical authority.',
      'Implementation/evidence applicability and write authorization are not inferred from coverage.']};
}

// Names/coverage labels never participate in execution identity. Independent
// samples and configurations do; one execution retains every coverage reason.
export function executionIdentity(work,binding) {
  requireFact(nonempty(binding?.source)&&nonempty(binding?.tools)&&nonempty(binding?.profile),
    'missing execution source/tool/profile binding');
  requireFact(nonempty(work.kind)&&nonempty(work.configuration)&&nonempty(work.name),
    'missing execution identity');
  return verificationDigest({binding:{source:binding.source,tools:binding.tools,profile:binding.profile},kind:work.kind,configuration:work.configuration,
    target:work.target??null,name:work.name,binary:work.binary??null,sample:work.sample??null});
}

export function mergeExecutions(work,binding) {
  const merged=new Map();
  for(const item of work) {
    requireFact(Array.isArray(item.witnesses)&&item.witnesses.length>0&&
      Array.isArray(item.reasons)&&item.reasons.length>0,'execution lost coverage');
    const identity=executionIdentity(item,binding),old=merged.get(identity);
    merged.set(identity,{...item,identity,prerequisites:unique([...(old?.prerequisites??[]),...(item.prerequisites??[])]),witnesses:unique([...(old?.witnesses??[]),...item.witnesses]),
      reasons:unique([...(old?.reasons??[]),...item.reasons])});
  }
  return [...merged.values()].sort((a,b)=>a.identity.localeCompare(b.identity));
}

export function resolveVerification(plan,tests,binding) {
  requireFact(Array.isArray(tests),'missing actual test inventory');
  const seen=new Set();
  for(const test of tests) {
    requireFact(nonempty(test.target)&&nonempty(test.name)&&nonempty(test.configuration)&&
      typeof test.ignored==='boolean','malformed test identity');
    const key=canonical([test.target,test.configuration,test.name]);
    requireFact(!seen.has(key),'duplicate test inventory identity');seen.add(key);
  }
  const work=[];
  for(const witness of plan.witnesses) {
    const common={witnesses:[witness.id],reasons:witness.reasons,prerequisites:witness.prerequisites};
    if(witness.kind==='command') {
      work.push({...common,kind:'command',configuration:'project',name:witness.command});continue;
    }
    const selected=tests.filter(test=>witness.kind==='all_debug_tests'
      ?test.configuration.endsWith('/test/debug')
      :test.target===witness.target&&test.configuration===witness.configuration&&
        (witness.name_prefix===undefined||test.name.startsWith(witness.name_prefix)));
    requireFact(selected.length>0,`zero/stale test selector ${witness.id}`);
    for(const test of selected) {
      requireFact(!test.ignored,`required test is ignored: ${test.name}`);
      work.push({...common,...test,kind:'test'});
    }
  }
  const executions=mergeExecutions(work,binding);
  requireFact(plan.status==='no_changes'||executions.length>0,'zero required executions');
  return {...plan,binding,executions,
    prerequisites:unique(work.flatMap(row=>row.prerequisites)),
    scheduled_count:work.length,unique_execution_count:executions.length};
}

export function verifyExecutionResults(selection,results,{source_before,source_after,process_failed=false}) {
  const failures=[],expected=new Set(selection.executions.map(row=>row.identity)),seen=new Set();
  if(source_before!==selection.binding.source||source_after!==source_before)failures.push('source_drift');
  if(process_failed)failures.push('process_failed');
  for(const result of results) {
    if(!expected.has(result.identity))failures.push('unexpected_execution');
    if(seen.has(result.identity))failures.push('duplicate_result');
    seen.add(result.identity);
    if(result.status!=='passed')failures.push(`execution_${result.status??'incomplete'}`);
  }
  for(const identity of expected)if(!seen.has(identity))failures.push('missing_execution');
  if(selection.status!=='selected'||expected.size===0)failures.push('no_verification_execution');
  return {pass:failures.length===0,failures:unique(failures),required:expected.size,observed:seen.size,
    scope:'Observed selected execution completion, not introspection of every assertion.'};
}

// Cargo retains ownership of rustdoc execution. Compare its actual list and
// named results; exit zero alone also permits ignored or filtered doctests.
export function decodeRustdocList(result) {
  requireFact(result.status===0&&result.signal==null,'rustdoc list failed');
  const names=[...result.stdout.matchAll(/^(.+): test$/gm)].map(row=>row[1]);
  const counts=[...result.stdout.matchAll(/^(\d+) tests?, (\d+) benchmarks?$/gm)];
  requireFact(names.length>0&&new Set(names).size===names.length&&counts.length>0&&
    counts.every(row=>Number(row[2])===0)&&
    counts.reduce((sum,row)=>sum+Number(row[1]),0)===names.length,
  'zero, duplicate or incomplete rustdoc inventory');
  return names.sort();
}

export function verifyRustdocResults(result,expected) {
  requireFact(result.status===0&&result.signal==null,'rustdoc execution failed');
  requireFact(Array.isArray(expected)&&expected.length>0&&new Set(expected).size===expected.length,
    'missing rustdoc inventory');
  const rows=[...result.stdout.matchAll(/^test (.+) \.\.\. (ok|FAILED|ignored[^\r\n]*)$/gm)];
  const summaries=[...result.stdout.matchAll(/^test result: (ok|FAILED)\. (\d+) passed; (\d+) failed; (\d+) ignored; (\d+) measured; (\d+) filtered out; finished in [^\r\n]+$/gm)];
  requireFact(summaries.length>0&&summaries.every(row=>row[1]==='ok'&&
    row.slice(3,7).every(value=>Number(value)===0))&&
    summaries.reduce((sum,row)=>sum+Number(row[2]),0)===expected.length&&
    rows.length===expected.length&&rows.every(row=>row[2]==='ok')&&
    JSON.stringify(rows.map(row=>row[1].replace(/ - (compile fail|compile)$/,'')).sort())===JSON.stringify([...expected].sort()),
  'rustdoc missing, ignored, failed, filtered or incomplete executions');
  return {tests:[...expected].sort(),passed:expected.length,failed:0,ignored:0};
}

// A result is emitted by the runner at completion, inside its existing report.
// It is an integrity-bound local observation, not authority or authentication.
export function verificationOutcomeRecord(report) {
  requireFact(report.schema_version===3&&report.kind==='verification-run'&&
    ['completed','failed','refused'].includes(report.status)&&typeof report.execution_started==='boolean'&&
    typeof report.pass==='boolean'&&report.pass===(report.status==='completed')&&
    Number.isSafeInteger(report.started_at_ms),'incomplete verification outcome');
  requireFact(report.source?.digest===createHash('sha256').update(JSON.stringify(report.source.files)).digest('hex'),
    'outcome source closure differs');
  const basis=report.basis??null;
  if(basis)requireFact(basis.inputs.source===report.source.digest&&basis.digest===verificationDigest(basis.inputs)&&
    basis.inputs.tools===verificationDigest(report.tool_inputs),'outcome basis differs');
  if(report.pass)requireFact(report.final_source&&report.selection&&
    verifyExecutionResults(report.selection,report.results,{source_before:report.source.digest,
      source_after:report.final_source.digest}).pass,'completed outcome lacks observed completion');
  const value={schema_version:1,kind:'verification-outcome',producer:'managed-node-runner/1',
    source:{commit:report.source.commit,digest:report.source.digest},basis,
    started_at_ms:report.started_at_ms,execution_started:report.execution_started,status:report.status,pass:report.pass,
    selection_digest:report.selection?verificationDigest(report.selection):null,
    results_digest:verificationDigest(report.results),completion:report.completion??null,
    final_source:report.final_source??null,error:report.error??null,limits:report.limits};
  return {...value,digest:verificationDigest(value)};
}

// This is requested work, not reusable test evidence. Full runs cover the same
// source even when a caller changes its diff base, label or sampling explanation.
export function verificationBasis(source,profile,tools) {
  requireFact(/^[a-f0-9]{64}$/.test(source)&&['quick','affected','full'].includes(profile)&&
    /^[a-f0-9]{64}$/.test(tools),'missing comparison inputs');
  const inputs={source,profile,tools};
  return {inputs,digest:verificationDigest(inputs)};
}

export function assessVerificationRepeat(basis,previous=[],disposition=null,candidateCommit=null) {
  requireFact(basis?.digest===verificationDigest(basis.inputs),'invalid current comparison basis');
  const comparable=previous.filter(row=>row.verified===true&&row.report?.execution_started===true&&
    row.report.basis?.digest===basis.digest);
  // Observation order comes from the retained report, not its name or mtime.
  comparable.sort((a,b)=>b.report.started_at_ms-a.report.started_at_ms||a.digest.localeCompare(b.digest));
  const prior=comparable[0]??null;
  const result={comparison:prior?'same_requested_work':'unknown',trigger:prior?{
    path:prior.path,digest:prior.digest,status:prior.report.status}:null,
    allowed:true,disposition:null,reason:prior?'not_full':'no_verified_comparable_execution',
    limits:['Only retained reports in this output root and explicitly supplied reports are observed.',
      'A supplied purpose is checkable input, not proof that repeating work is worthwhile.']};
  if(disposition!==null) {
    requireFact(prior&&basis.inputs.profile==='full','disposition has no comparable full trigger');
    requireFact(disposition.schema_version===1&&disposition.trigger_digest===prior.digest&&
      disposition.basis_digest===basis.digest,'stale disposition source or trigger');
    requireFact(['reproduce','sample','diagnose'].includes(disposition.purpose)&&
      nonempty(disposition.question)&&nonempty(disposition.next_step),
      'disposition needs a purpose, concrete question and next step');
    result.disposition={schema_version:1,trigger_digest:prior.digest,basis_digest:basis.digest,
      purpose:disposition.purpose,question:disposition.question,next_step:disposition.next_step};
  }
  if(prior&&basis.inputs.profile==='full') {
    result.allowed=result.disposition!==null;
    result.reason=result.allowed?'explicit_rerun_purpose':'repeat_requires_disposition';
  }
  if(basis.inputs.profile==='full') {
    const atCandidate=previous.filter(row=>row.report?.basis?.digest===basis.digest&&
      row.report.source?.commit===candidateCommit&&row.report.execution_started!==false);
    const isConfirmed=row=>row.verified&&row.result_confirmed;
    const confirmed=atCandidate.filter(isConfirmed);
    const successes=confirmed.filter(row=>row.result_status==='completed'&&row.report.result_record?.pass===true);
    const failures=confirmed.filter(row=>row.result_status==='failed');
    const unknown=atCandidate.filter(row=>!isConfirmed(row));
    const status=successes.length&&failures.length?'conflicting':
      unknown.length?'unknown':successes.length?'available':failures.length?'failed':'unknown';
    const original=row=>({path:row.path,report_digest:row.digest,result_digest:row.report.result_record.digest});
    result.result_history={status,completed:successes.map(original),failed:failures.map(original),
      unknown:unknown.map(row=>({path:row.path,report_digest:row.digest??null})),
      scope:'Confirmed results for this candidate and full verification basis at the time of this request.'};
    if(status==='available'&&prior?.publication_bound&&successes.includes(prior)) {
      const signal=verificationDigest(['keelume.full-repeat.v1',candidateCommit,basis.digest,prior.report.result_record.digest]);
      result.rework_signal={kind:'repeated_full_verification',signal_id:'sha256:'+signal,candidate_commit:candidateCommit,
        basis_digest:basis.digest,source_digest:basis.inputs.source,original_result:original(prior),operation:'check full',
        decision:'Use the existing fixed result, or state the question that a new full run will answer.',
        disclosure:'local_only',write_authorized:false};
    }
  }
  return result;
}

// No inferred budgets or subtraction of unknown costs. Wall time is only
// comparable within the actual same work/tool/environment basis, not causality.
export function verificationCostComparison(basis,current,previous) {
  const observed=value=>typeof value==='number'&&Number.isFinite(value)&&value>=0;
  if(!previous?.verified||previous.report.basis?.digest!==basis.digest||
    previous.report.status!=='completed'||current.status!=='completed'||
    !observed(current.costs?.total_ms)||!observed(previous.report.costs?.total_ms)||
    !current.selection?.executions?.length||!previous.report.selection?.executions?.length||
    verificationDigest(current.selection.executions.map(row=>row.identity).sort())!==
      verificationDigest(previous.report.selection.executions.map(row=>row.identity).sort()))
    return {status:'unknown',delta_ms:null,reason:'missing, incomplete or incomparable observation'};
  return {status:'comparable',prior_digest:previous.digest,
    delta_ms:current.costs.total_ms-previous.report.costs.total_ms,
    scope:'Observed wall time only; cache warmth, host load and causal attribution remain unmeasured.'};
}

// Advisory only. Inputs must retain their observed revision sources; this does
// not implement SPEC validity, approval, authorization or natural-language intent.
// Paired observations retain the fixed governor's Task revision fields.
export function scopeRevisionSignal(before,after) {
  const unknown=reason=>({status:'unknown',reason,added:[],removed:[],authority:false});
  if(!before||!after)return unknown('no paired formal revision observations');
  const a=before.model,b=after.model;
  if(!a||!b||a.task_id!==b.task_id||!(b.revision>a.revision)||
    !['frozen','approved'].includes(a.state)||!['frozen','approved'].includes(b.state)||
    !Array.isArray(a.allowed_paths)||!Array.isArray(b.allowed_paths)||
    ![before,after].every(row=>nonempty(row.path)&&/^[a-f0-9]{64}$/.test(row.digest)))
    return unknown('revision identity or provenance is incomplete');
  const commitments=({allowed_paths,revision,state,...rest})=>rest;
  const fields=unique([...Object.keys(commitments(a)),...Object.keys(commitments(b))]);
  const changed_fields=fields.filter(key=>canonical(a[key])!==canonical(b[key]));
  return {status:changed_fields.length?'unknown':'structured_scope_delta',changed_fields,
    reason:changed_fields.length?'other structured SPEC content changed; no unchanged-commitment inference':null,
    sources:[before,after].map(({path,digest})=>({path,digest})),
    task_id:a.task_id,revisions:[a.revision,b.revision],
    added:unique(b.allowed_paths.filter(path=>!a.allowed_paths.includes(path))),
    removed:unique(a.allowed_paths.filter(path=>!b.allowed_paths.includes(path))),authority:false,
    limits:['Equal structured SPEC fields do not prove unchanged prose, external declarations or intent.',
      'Path deltas are signals, not failure counts, workload estimates or permission.']};
}

// Retiring a physical artifact is separate from an execution or formal Evidence.
// Unknown users/dependencies never become an empty dependency set by default.
export function classifyVerificationRetention(artifacts) {
  requireFact(Array.isArray(artifacts),'missing artifact observations');
  const seen=new Set();
  return artifacts.map(row=>{
    requireFact(nonempty(row.path)&&row.path.startsWith('/')&&!seen.has(row.path),
      'retention needs distinct exact absolute paths');seen.add(row.path);
    let status,reason;
    if(row.exists!==true){status='unavailable';reason='original is missing; summary or rerun cannot replace it';}
    else if(!/^[a-f0-9]{64}$/.test(row.digest??'')){status='unknown';reason='content identity unverified';}
    else if(!Array.isArray(row.live_claims)){status='unknown';reason='evidence dependencies unverified';}
    else if(row.live_claims.length){status='retain';reason='required by live claims';}
    else if(row.irreplaceable===true){status='retain';reason='irreplaceable original witness';}
    else if(row.dependencies_complete!==true||row.in_use!==false){status='unknown';reason='dependency or active-use check incomplete';}
    else if(row.rebuildable===true&&nonempty(row.rebuild)){
      status='retirement_candidate';reason='rebuildable with checked absence of live dependencies and active users';
    } else {status='retain';reason='no verified reconstruction path';}
    return {...row,status,reason,delete_authorized:false};
  });
}

// The independent Rust parser owns nextest bytes, selection grammar and events.
// These guards retain the coordinator's architecture and source/tool policy.
export function validateNextestInventory(decoded,rules,requiredTargets) {
  requireFact(Array.isArray(decoded?.tests)&&Array.isArray(decoded.targets),
    'missing shared parser inventory');
  const targets=new Set(decoded.targets);
  requireFact(targets.size===decoded.targets.length&&decoded.targets.every(nonempty),
    'invalid shared parser target identities');
  for(const target of targets)requireFact(rules.targets.some(row=>row.id===target),
    'unknown nextest target '+target);
  for(const target of requiredTargets)requireFact(targets.has(target),'missing required target '+target);
  requireFact(decoded.tests.every(row=>targets.has(row.target)&&nonempty(row.name)&&
    nonempty(row.configuration)&&nonempty(row.binary_id)&&nonempty(row.binary_path)&&
    nonempty(row.output_name)&&typeof row.ignored==='boolean'),'invalid shared parser test identities');
  return decoded.tests;
}

export function validateNextestSelection(selection,inventory) {
  requireFact(selection&&Array.isArray(selection.executions)&&selection.binding&&
    inventory?.binding&&canonical(inventory.binding)===canonical(selection.binding),
    'nextest inventory source/tool/profile binding mismatch');
  const selected=selection.executions.filter(row=>row.kind==='test');
  requireFact(selected.length>0&&Array.isArray(inventory.binaries)&&Array.isArray(inventory.tests),
    'missing nextest selection/binaries');
  const listed=new Map(),binaries=new Map();
  for(const row of inventory.tests) {
    requireFact(!listed.has(row.output_name),'duplicate normalized nextest identity');
    listed.set(row.output_name,row);
  }
  for(const row of inventory.binaries) {
    requireFact(nonempty(row.binary_id)&&nonempty(row.binary_path)&&
      /^[a-f0-9]{64}$/.test(row.binary??'')&&!binaries.has(row.binary_id),
      'duplicate or unbound nextest binary');
    binaries.set(row.binary_id,row);
  }
  const used=new Set();
  for(const row of inventory.tests) {
    requireFact(binaries.get(row.binary_id)?.binary_path===row.binary_path,
      'nextest inventory binary mismatch');used.add(row.binary_id);
  }
  requireFact(used.size===binaries.size,'unexpected nextest inventory binary');
  const pairs=new Set(),identities=new Set();
  for(const row of selected) {
    const actual=listed.get(row.output_name),binary=actual&&binaries.get(actual.binary_id);
    requireFact(actual&&actual.ignored===false&&row.ignored===false&&
      ['target','configuration','name','binary_id','binary_path','output_name'].every(key=>row[key]===actual[key])&&
      row.binary===binary.binary&&row.identity===executionIdentity(row,selection.binding),
      'selected nextest test is ignored, unknown or has a stale binding');
    const pair=canonical([row.binary_id,row.name]);
    requireFact(!pairs.has(pair)&&!identities.has(row.identity),'duplicate selected nextest identity');
    pairs.add(pair);identities.add(row.identity);
  }
  return selected;
}

export function bindNextestResults(parsed,selection,inventory) {
  const selected=validateNextestSelection(selection,inventory);
  requireFact(Array.isArray(parsed?.results),'missing shared parser results');
  const expected=new Map(selected.map(row=>[canonical([row.binary_id,row.name]),row]));
  const observed=new Map();
  for(const row of parsed.results) {
    const pair=canonical([row.binary_id,row.name]);
    requireFact(expected.has(pair)&&!observed.has(pair)&&['passed','failed'].includes(row.status),
      'unknown, duplicate or incomplete shared parser result');
    observed.set(pair,row.status);
  }
  requireFact(observed.size===expected.size,'missing shared parser result');
  return selected.map(row=>({identity:row.identity,status:observed.get(canonical([row.binary_id,row.name]))}));
}
