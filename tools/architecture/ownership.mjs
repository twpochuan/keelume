import {ROOT, demand, pairKey, targetKey, definitionOrigins} from './runner.mjs';
import {resolve} from 'node:path';

export function validateInventory(actual,rules) {
  demand(rules.schema_version===1,'unsupported architecture rule schema');
  const ids=new Set();
  for(const t of rules.targets) {
    demand(!ids.has(t.id),`duplicate target rule ${t.id}`);ids.add(t.id);
    demand(t.id===targetKey(t),'target id disagrees with identity');
    const observed=actual.find(x=>x.id===t.id);
    demand(observed,`missing Cargo target ${t.id}`);
    for(const key of ['package','package_id','package_version','manifest','kind','name','src','test','doctest']) demand(observed[key]===t[key],`Cargo inventory delta ${t.id} ${key}`);
    demand(JSON.stringify(observed.features)===JSON.stringify(t.features),`unhandled feature resolution ${t.id}`);
    if(t.disposition==='tool') demand(typeof t.reason==='string'&&t.reason.length>0,'tool exclusion needs a reason');
    else demand(t.disposition==='analyze','target has no analysis disposition');
  }
  demand(actual.length===ids.size,'new Cargo target has no explicit rule disposition');
  const configurations=new Set();
  for(const config of rules.configurations) {
    demand(!configurations.has(config.id)&&ids.has(config.target),`duplicate/unknown configuration ${config.id}`);
    configurations.add(config.id);
  }
}

export function ownerIndex(target) {
  const owners=new Map(), prefixes=new Set(),modules=new Map();
  for(const owner of target.owners) {
    demand(!owners.has(owner.id)&&!prefixes.has(owner.prefix),`duplicate/ambiguous owner rule ${target.id}/${owner.prefix}`);
    demand(['production','test-adapter','tool'].includes(owner.class),'unknown owner class');
    owners.set(owner.id,owner);prefixes.add(owner.prefix);
  }
  for(const entry of target.modules) {
    demand(!modules.has(entry.module),`duplicate module rule ${target.id}/${entry.module}`);
    const matches=target.owners.filter(o=>entry.module===o.prefix||(!o.root_only&&entry.module.startsWith(o.prefix+'::'))).sort((a,b)=>b.prefix.length-a.prefix.length);
    demand(matches.length&&matches[0].id===entry.owner,`unmapped or non-longest owner ${target.id}/${entry.module}`);
    demand(owners.has(entry.owner),'module refers to unknown owner');modules.set(entry.module,entry.owner);
  }
  demand(modules.has(target.crate_name),`missing root module rule ${target.id}`);
  const definitionOwners=target.definition_owners||[];
  demand(Array.isArray(definitionOwners)&&definitionOwners.length<=1,'ambiguous definition owner rules');
  for(const owner of definitionOwners) {
    demand(Object.keys(owner).sort().join(',')==='class,id,origin'&&typeof owner.id==='string'&&owner.id.length>0&&
      !owners.has(owner.id)&&owner.class==='test-adapter'&&owner.origin==='ast-pass-test-harness','invalid/overlapping definition owner rule');
    owners.set(owner.id,owner);
  }
  return {owners,modules,definitionOwners};
}

export function projectGraph(results,rules,{nonce,source,rulesDigest}={}) {
  const cfgSets=new Map();
  for(const set of rules.cfg_sets||[]) {
    demand(typeof set.id==='string'&&!cfgSets.has(set.id)&&Array.isArray(set.cfg)&&set.cfg.length>0,'missing/duplicate compiler cfg set');
    demand(set.cfg.every(row=>Array.isArray(row)&&row.length===2&&typeof row[0]==='string'&&(row[1]===null||typeof row[1]==='string')),'malformed compiler cfg set');
    demand(new Set(set.cfg.map(row=>JSON.stringify(row))).size===set.cfg.length,'duplicate compiler cfg item');
    cfgSets.set(set.id,set.cfg);
  }
  const indexes=new Map(rules.targets.filter(t=>t.disposition==='analyze').map(t=>[t.id,ownerIndex(t)]));
  for(const [target,idx] of indexes)for(const owner of idx.definitionOwners)
    for(const [other,otherIndex] of indexes)if(other!==target)
      demand(!otherIndex.owners.has(owner.id),'definition owner overlaps another target responsibility');
  const nodes=new Map(),edges=new Map(),pairs=new Map();
  const observations=[];
  for(const result of results) {
    demand(result.complete,'unfinished compiler invocation');
    const definitions=definitionOrigins(result);
    if(nonce!==undefined) demand(result.nonce===nonce&&result.source===source&&result.rules===rulesDigest,'candidate/config/source result mismatch');
    demand(result.triple===rules.compiler.host,'compiler target mismatch');
    const targets=rules.targets.filter(t=>t.disposition==='analyze'&&t.package===result.cargo.CARGO_PKG_NAME&&resolve(ROOT,t.src)===result.src&&t.crate_name===result.crate_name);
    demand(targets.length===1,`unknown/ambiguous analyzed target ${result.cargo.CARGO_PKG_NAME}/${result.src}`);
    const target=targets[0],key=pairKey(target,result.test,result.profile);
    demand(result.cargo.CARGO_MANIFEST_PATH===resolve(ROOT,target.manifest)&&result.cargo.CARGO_MANIFEST_DIR===resolve(ROOT,target.manifest,'..'),'Cargo package manifest identity mismatch');
    demand(target.package_version===result.cargo.CARGO_PKG_VERSION,'Cargo package version identity mismatch');
    const config=rules.configurations.find(c=>c.id===key);
    demand(config,`unhandled target configuration ${key}`);
    demand(JSON.stringify(result.features)===JSON.stringify(config.features||[]),`unhandled feature configuration ${key}`);
    demand(Array.isArray(result.cfg)&&result.cfg.length>0&&cfgSets.has(config.cfg_set)&&JSON.stringify(result.cfg)===JSON.stringify(cfgSets.get(config.cfg_set)),`actual compiler cfg mismatch ${key}`);
    demand(config.debug_assertions===result.debug_assertions,`actual cfg mismatch ${key}`);
    const actual=[...result.modules].sort(),expected=[...config.modules].sort();
    demand(JSON.stringify(actual)===JSON.stringify(expected),`loaded module inventory mismatch ${key}`);
    const idx=indexes.get(target.id);
    const projectedDefinitions=new Map();
    if(idx.definitionOwners.length) {
      demand(Array.isArray(config.definition_owners),'missing configuration definition owner inventory');
      for(const entry of config.definition_owners) {
        demand(Object.keys(entry).sort().join(',')==='definition,owner'&&!projectedDefinitions.has(entry.definition),'duplicate/malformed configuration definition owner');
        const definition=definitions.get(entry.definition),owner=idx.owners.get(entry.owner);
        demand(definition?.origin==='ast-pass-test-harness'&&definition.kind==='Fn'&&owner?.origin===definition.origin,'definition owner origin/identity mismatch');
        projectedDefinitions.set(entry.definition,entry.owner);
      }
      demand([...definitions.values()].filter(d=>d.origin==='ast-pass-test-harness'&&d.kind==='Fn').length===projectedDefinitions.size,'incomplete configuration definition owner inventory');
    } else demand(config.definition_owners===undefined||Array.isArray(config.definition_owners)&&config.definition_owners.length===0,'definition mapping without an owner');
    for(const module of result.modules) demand(idx.modules.has(module),`unmapped module ${module}`);
    for(const owner of idx.owners.values()) nodes.set(owner.id,{id:owner.id,package:target.package,class:owner.class});
    for(const ref of result.edges) {
      const from=projectedDefinitions.get(ref.source)||idx.modules.get(ref.from);
      demand(from,`unmapped source endpoint ${ref.source}`);
      demand(ref.source===ref.from||ref.source.startsWith(ref.from+'::'),`definition/module mismatch ${ref.source}`);
      let to;
      if(ref.local) {
        to=projectedDefinitions.get(ref.target)||idx.modules.get(ref.to);demand(to,`unmapped local target endpoint ${ref.target}`);
        demand(ref.target===ref.to||ref.target.startsWith(ref.to+'::'),`target definition/module mismatch ${ref.target}`);
      } else {
        const external=rules.targets.filter(t=>t.disposition==='analyze'&&t.kind==='lib'&&(ref.to===t.crate_name||ref.to.startsWith(t.crate_name+'::')));
        demand(external.length<=1,'ambiguous external workspace target');
        if(!external.length) continue; // Third-party references are retained in raw facts, outside this owner policy.
        const ext=external[0],extIndex=indexes.get(ext.id);
        to=extIndex.modules.get(ref.to);demand(to,`unmapped external workspace endpoint ${ref.target}`);
        for(const owner of extIndex.owners.values()) nodes.set(owner.id,{id:owner.id,package:ext.package,class:owner.class});
      }
      if(from!==to) edges.set(`${from}>${to}`,{from,to});
    }
    pairs.set(key,(pairs.get(key)||0)+1);
    observations.push({id:key,required:config.required,facts:result.path,modules:result.modules.length,references:result.edges.length,
      definitions:result.definitions.length,definition_owners:[...projectedDefinitions].map(([definition,owner])=>({definition,owner})),
      environment_inputs:result.environment_inputs,inputs:result.inputs});
  }
  for(const config of rules.configurations.filter(c=>c.required)) demand(pairs.has(config.id),`missing required target/configuration ${config.id}`);
  return {nodes:[...nodes.values()],edges:[...edges.values()],observations,required:rules.configurations.filter(c=>c.required).length,analyzed_pairs:pairs.size,invocations:results.length};
}
