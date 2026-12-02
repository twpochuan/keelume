// One-time RF-003 inventory drafting. Prints a reviewable candidate to stdout;
// never writes architecture/rules.json, never reports gate success, never runs
// from the normal check entry point. New violation keys are NOT approved debt.
import {json,readArchitectureAnalysis,inventory,metadata,pairKey,ROOT,hash,PIN,demand} from './runner.mjs';
import {relative,join} from 'node:path';
import {projectGraph,validateInventory} from './ownership.mjs';
import {evaluateGraph,checkDeclarations} from './policy.mjs';

demand(process.argv.length===3,'usage: prepare-rules.mjs <complete-analysis.json>');
const report=readArchitectureAnalysis(process.argv[2]),previous=json(join(ROOT,'architecture/rules.json'));
demand(report.steps.length===2&&report.steps.every(s=>s.status===0&&!s.signal),'both acquisition profiles must complete');
demand(JSON.stringify(previous.compiler)===JSON.stringify(PIN),'previous compiler differs from pin');
const meta=metadata(),targets=inventory(meta);
const identity=p=>JSON.stringify([p.id,p.name,p.version,p.manifest_path,p.source]);
demand(JSON.stringify(meta.packages.map(identity).sort())===JSON.stringify(report.cargo_packages.map(identity).sort()),'metadata package identities differ from acquisition');
const allowedPackages=previous.allowedPackages;
const classes={...previous.classes,'keelume-app':'production'};

// Keep existing live owner identities and boundaries verbatim. Add only named
// RF-003 responsibilities; do not derive policy classes from module spelling.
const productionAdditions={
  'keelume-model':['artifact','declaration','event','path','workspace'],
  'keelume-app':[
    'attempt','attempt::git_probe','attempt::mutation','attempt::path_io','attempt::service',
    'binding','capsule','capsule::service','codex','command_execution','compile','context','error',
    'evidence','evidence::git_input','evidence::mutation','evidence::query','evidence::service',
    'finding','finding::api','finding::service','hook','lease','lease::service','mutation','output',
    'plan_transition','plan_transition::service','planning','planning::api','planning::service',
    'project','project_bootstrap','project_bootstrap::service','query','recovery','recovery::mutation',
    'release','release::mutation','release::service','review','review::service','runtime',
    'work_package_spec','work_package_spec::api','work_package_spec::service','wire',
  ],
};
const privateAdapters={
  'keelume-model':['path::tests'],
  'keelume-engine':[
    'attempt::path_policy::tests','attempt::pure_contract',
    'compile::graph::compile_work_contract',
    'evidence::compiler::tests','evidence::input_facts::tests',
    'evidence::policy::tests','evidence::replay::tests','lease::pure_guard_contract',
    'project_bootstrap::policy::tests','release::policy::tests',
    'review::compiler::pure_binding_contract','review::pure_test_support',
    'review::root_contract','work_package_spec::pure_test_support',
  ],
  'keelume-app':Object.entries({
    attempt:['attempt_fixed_diff_contract','attempt_replay_contract','attempt_review_contract',
      'attempt_start_contract','attempt_workspace_contract','path_authority_contract'],
    capsule:['allowed_action_contract','capsule_attempt_integration_contract',
      'capsule_generation_contract','capsule_overflow_contract'],
    command_execution:['tests'],
    compile:['phase_work_contract','store_compilation_contract','v01_benchmark','verified_replay_support'],
    evidence:['evidence_input_reuse_contract','evidence_manifest_store_contract','evidence_ordering_contract',
      'evidence_recovery_contract','evidence_scale_contract','evidence_vector_contract'],
    finding:['finding_draft_vector_contract','finding_eligibility_contract','finding_historical_replay_contract',
      'finding_ledger_recovery_contract','finding_resolution_contract','finding_scope_gate_contract'],
    lease:['lease_guard_contract'],
    plan_transition:['plan_transition_attempt_capsule_contract','plan_transition_blocker_contract',
      'plan_transition_carry_contract','plan_transition_recovery_scale_contract','plan_transition_timeline_contract'],
    planning:['planning_engine_contract','planning_lifecycle_contract','planning_state_contract',
      'planning_store_contract','planning_workspace_contract'],
    project_bootstrap:['contract','negative_contract','recovery_contract','workspace_contract'],
    release:['complete_owner_contract','release_evidence_contract','release_matrix_contract',
      'release_reconciliation_recovery_contract','release_scale_contract','release_semantic_current_contract','release_vector_contract'],
    review:['review_contract','review_delta_contract','review_finding_contract',
      'review_identity_result_contract','review_publication_contract','review_scale_contract'],
    runtime:['tests'],
    work_package_spec:['service_contract','work_package_spec_contract','work_package_spec_delta_contract','work_package_spec_frontier_contract',
      'work_package_spec_lifecycle_contract','work_package_spec_negative_contract','work_package_spec_review_contract','work_package_spec_scale_contract'],
    test_support:['planning','review','work_package_spec','attempt','plan_transition','release'],
  }).flatMap(([family,names])=>names.map(name=>family+'::'+name)).concat('test_support'),
};
const configurations=[],cfgSets=new Map();
for(const target of targets) {
  demand(classes[target.package],'unclassified package '+target.package);
  target.disposition=target.package==='xtask'?'tool':'analyze';
  if(target.disposition==='tool') {
    target.reason='Development-only thin Node runner launcher; no product dependency, compiled by cargo xtask, excluded from the bounded product reference matrix.';
    continue;
  }
  const results=report.results.filter(r=>r.cargo.CARGO_PKG_NAME===target.package&&relative(ROOT,r.src)===target.src&&r.crate_name===target.crate_name);
  demand(results.length>0,'missing measured target '+target.id);
  const modules=[...new Set(results.flatMap(r=>r.modules))].sort();
  const normal=new Set(results.filter(r=>!r.test).flatMap(r=>r.modules));
  const baseClass=target.kind==='test'||classes[target.package]==='test-adapter'?'test-adapter':'production';
  const old=previous.targets.find(t=>t.id===target.id);
  const owners=old?old.owners.filter(o=>modules.includes(o.prefix)).map(o=>({...o})):[
    {id:target.id+'::<root>',prefix:target.crate_name,root_only:target.kind==='lib',class:baseClass},
  ];
  function add(name,classification) {
    const prefix=target.crate_name+'::'+name;
    demand(modules.includes(prefix),'declared owner has no measured module '+prefix);
    const existing=owners.find(o=>o.prefix===prefix);
    if(existing) {demand(existing.class===classification,'owner class changed '+prefix);return;}
    owners.push({id:target.id+'::'+name,prefix,root_only:name==='test_support',class:classification});
  }
  if(target.kind==='lib') {
    for(const name of productionAdditions[target.package]||[]) add(name,'production');
    for(const name of privateAdapters[target.package]||[]) add(name,'test-adapter');
  }
  // App entry/API and I/O owners remain separate. The old command facade's
  // model/error/service remain one responsibility, with tests specialized below.
  if(target.package==='keelume-app'&&target.kind==='lib') {
    for(const owner of owners) if(owner.class==='production'&&owner.prefix!=='keelume_app::command_execution')
      owner.root_only=true;
  }
  target.owners=owners;
  // A separate definition responsibility, never an invented lexical module.
  // This remains an unreviewed draft until fixed-candidate qualification/review.
  const harnessOwner=target.id+'::<compiler-test-harness>';
  target.definition_owners=results.some(r=>r.definitions.some(d=>d.origin==='ast-pass-test-harness'&&d.kind==='Fn'))?
    [{id:harnessOwner,class:'test-adapter',origin:'ast-pass-test-harness'}]:[];
  target.modules=modules.map(module=>{
    const found=owners.filter(o=>module===o.prefix||(!o.root_only&&module.startsWith(o.prefix+'::'))).sort((a,b)=>b.prefix.length-a.prefix.length)[0];
    demand(found,'unmapped measured module '+target.id+'/'+module);
    if(baseClass==='production') demand(normal.has(module)===(found.class==='production'),
      'normal/test-only module classification needs explicit review '+module);
    return {module,owner:found.id};
  });
  const seen=new Set();
  for(const r of results) {
    const id=pairKey(target,r.test,r.profile);
    demand(!seen.has(id),'duplicate measured configuration '+id);seen.add(id);
    demand(['debug','release'].includes(r.profile),'unknown measured profile '+id);
    const cfgSet=hash(JSON.stringify(r.cfg));cfgSets.set(cfgSet,r.cfg);
    // Shared lib-test invocation carries both relocated Store and benchmark
    // release obligations. It is not evidence those tests were executed.
    const releaseRequired=target.id==='keelume-app/lib/keelume_app'&&r.test&&r.profile==='release';
    const prior=previous.configurations.find(c=>c.id===id);
    configurations.push({id,target:target.id,test:r.test,profile:r.profile,debug_assertions:r.debug_assertions,
      cfg_set:cfgSet,features:r.features,required:r.profile==='debug'||releaseRequired||prior?.required===true,
      definition_owners:r.definitions.filter(d=>d.origin==='ast-pass-test-harness'&&d.kind==='Fn').map(d=>({definition:d.definition,owner:harnessOwner})),
      modules:[...r.modules].sort()});
  }
  // Do not let an absent additional release pair disappear just because only
  // required pairs are checked later. All current supported targets need both.
  const modes=target.kind==='test'?[true]:target.test?[false,true]:[false];
  for(const test of modes) for(const profile of ['debug','release'])
    demand(seen.has(pairKey(target,test,profile)),'missing current matrix pair '+pairKey(target,test,profile));
}
const release=configurations.find(c=>c.id==='keelume-app/lib/keelume_app/test/release');
for(const module of ['keelume_app::compile::store_compilation_contract','keelume_app::compile::v01_benchmark'])
  demand(release?.required&&release.modules.includes(module),'missing relocated required release obligation '+module);
const rules={
  schema_version:1,compiler:previous.compiler,
  source_baseline:{commit:report.source.commit,digest:report.source.digest,analysis_nonce:report.nonce,analysis_directory:report.directory},
  allowedPackages,classes,forbiddenOwnerEdges:previous.forbiddenOwnerEdges,targets,
  cfg_sets:[...cfgSets].map(([id,cfg])=>({id,cfg})),
  configurations:configurations.sort((a,b)=>a.id.localeCompare(b.id)),
  documentation_adapters:previous.documentation_adapters,
  additional_configuration_policy:'Analyze every current product/harness target in debug and release. Debug pairs and App lib-test release are required; the latter preserves relocated Store compilation and benchmark obligations. Other release pairs remain explicitly inventoried additional analysis.',
  // Never rename/append/remove approved debt automatically. The candidate is
  // deliberately not ready for adoption until semantic relocation review.
  debt:structuredClone(previous.debt),
};
validateInventory(targets,rules);
const graph=projectGraph(report.results,rules,{nonce:report.nonce,source:report.source.digest,rulesDigest:report.rulesDigest});
const modulePolicy=evaluateGraph({...graph,allowedPackages,forbiddenOwnerEdges:rules.forbiddenOwnerEdges,debt:{violations:[]}});
const declarations=checkDeclarations({packages:meta.packages,classes,allowedPackages,debt:{violations:[]}});
demand(![...modulePolicy.violations,...declarations.violations].some(v=>v.kind==='invalid-input'),'invalid provisional graph/declarations');
rules.candidate_review={
  status:'unreviewed; not gate success or authority',
  prior_rules_digest:hash(JSON.stringify(previous)),
  note:'Existing debt is copied unchanged, not reconciled. Provisional violations and retired mappings require fixed-candidate source/semantic review before writing effective rules; no global rename is authorized.',
  retired_targets:previous.targets.filter(t=>!targets.some(n=>n.id===t.id)).map(t=>t.id),
  retired_owners:previous.targets.flatMap(t=>(t.owners||[]).filter(o=>!targets.some(n=>n.owners?.some(x=>x.id===o.id))).map(o=>o.id)),
  new_owners:targets.flatMap(t=>(t.owners||[]).filter(o=>!previous.targets.some(p=>p.owners?.some(x=>x.id===o.id))).map(o=>o.id)),
  new_definition_owners:targets.flatMap(t=>(t.definition_owners||[]).filter(o=>!previous.targets.some(p=>p.definition_owners?.some(x=>x.id===o.id))).map(o=>o.id)),
  relocated_release_obligations:[
    // Prior identities refer to the original RF relocation source.
    {prior:'cpb-engine/test/store_compilation_contract/test/release',current:release.id,module:'keelume_app::compile::store_compilation_contract'},
    {prior:'cpb-v01-harness/bin/v01_benchmark/normal/release',current:release.id,module:'keelume_app::compile::v01_benchmark'},
    {prior:'cpb-v01-harness/bin/v01_benchmark/test/release',current:release.id,module:'keelume_app::compile::v01_benchmark'},
  ],
  benchmark_debug_limit:'Former normal/debug and test/debug benchmark pairs compiled a debug-rejected entry. The benchmark module is intentionally absent from App debug; shared production code is analyzed there, while the actual benchmark obligation is retained in required App test/release. This change requires explicit review, not a same-cfg equivalence claim.',
  provisional_violations:[...modulePolicy.violations,...declarations.violations]
    .map(({key,kind,from,to})=>({key,kind,from,to})).sort((a,b)=>a.key.localeCompare(b.key)),
};
console.log(JSON.stringify(rules,null,2));
