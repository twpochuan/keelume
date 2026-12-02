// One-run prerequisite for the installed pilot, not a reusable artifact cache.
import {existsSync,linkSync,lstatSync,mkdirSync,mkdtempSync,readFileSync,realpathSync,unlinkSync,writeFileSync} from 'node:fs';
import {homedir} from 'node:os';
import {dirname,join,isAbsolute,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';
import {withBuildGeneration,startStandaloneCargo,bindStandaloneTerminal,finishStandaloneCargo} from './retention.mjs';
import {ROOT,PIN,demand,save,execute,commandCompleted,sourceIdentity,fileHash,hash,readBoundBuildReceipt,publishBuildReceipt,artifactReferences,
  producerDirectory,withProducerReport,producerCommand,producerOriginals,assertRunnerBuildPath,prepareRunnerOutput} from './runner.mjs';

export function productTarget(outputRoot,compilerDigest) {
  demand(isAbsolute(outputRoot)&&/^[a-f0-9]{64}$/.test(compilerDigest),'product target needs absolute output root and compiler digest');
  // Reserved for this compiler-bound runner. The general target may contain
  // same-version artifacts built through an ambient compiler override.
  return join(outputRoot,'installed-product-'+compilerDigest);
}

export function productEnvironment(external,compiler) {
  demand(compiler&&isAbsolute(compiler),'ordinary product Cargo requires the verified absolute compiler executable');
  // RUSTC overrides both CARGO_BUILD_RUSTC and Cargo build.rustc. Removing
  // RUSTC instead would re-enable those alternate, unverified compiler paths.
  const env={CARGO_TARGET_DIR:external,CARGO_BUILD_BUILD_DIR:external,RUSTC:compiler,CARGO_BUILD_RUSTC:null,RUSTC_BOOTSTRAP:null,RUSTC_WRAPPER:'',RUSTC_WORKSPACE_WRAPPER:'',
    KEELUME_V01_BIN:null,KEELUME_V01_BUILD_RECEIPT:null,KEELUME_V01_BUILD_RECEIPT_SHA256:null,KEELUME_V01_BIN_SHA256:null};
  for(const key of Object.keys(process.env)) if(key.startsWith('KEELUME_ARCH_')) env[key]=null;
  return env;
}

// Cargo's incremental sessions serve a later native build. The managed private
// branch retires its emitted test products and can avoid creating those sessions
// when neither the caller nor its native Cargo configuration selected a policy.
export function privateIncrementalDefault(root, environment, outputKind) {
  if(outputKind!=='project_private'||Object.hasOwn(environment,'CARGO_TARGET_DIR')||
      Object.keys(environment).some(key=>key==='RUSTFLAGS'||key==='CARGO_INCREMENTAL'||
        /^CARGO_(?:BUILD_INCREMENTAL|PROFILE_.*_INCREMENTAL|.*RUSTFLAGS)$/.test(key)))return {};
  if(configuredCargoPolicy(root,environment,/incremental|rustflags|include|\\[uU]/i))return {};
  return {CARGO_INCREMENTAL:'0'};
}

function configuredCargoPolicy(root,environment,settings) {
  const home=environment.CARGO_HOME??join(environment.HOME??homedir(),'.cargo');
  // Treat any external Cargo configuration as a caller choice. Its contents
  // need not be loaded, interpreted, reported or copied by this runner.
  const external=[home];
  for(let parent=dirname(root);;parent=dirname(parent)){
    external.push(join(parent,'.cargo'));
    if(dirname(parent)===parent)break;
  }
  if(external.some(dir=>['config','config.toml'].some(name=>existsSync(join(dir,name)))))return true;
  const local=['Cargo.toml','tools/reference-evidence/rust/Cargo.toml','.cargo/config','.cargo/config.toml'];
  for(const name of local){
    const path=join(root,name);
    if(!existsSync(path))continue;
    // Yield to explicit values, included config, custom compiler flags and
    // escaped keys that could express any of these choices.
    if(settings.test(readFileSync(path,'utf8')))return true;
  }
  return false;
}

// The same Cargo command may compile a target rlib, a host build script,
// a procedural macro and a final executable. Only an rlib link invocation
// gets the managed debug override. All final images retain their diagnostics.
const rlibCompiler = `#!/bin/sh
kind='' next='' test='' link='' dir='' custom=''
for arg in "$@"; do
  case "$next" in
    kind) kind="$arg"; next=''; continue ;;
    dir) dir="$arg"; next=''; continue ;;
  esac
  case "$arg" in
    --crate-type) next=kind ;;
    --crate-type=*) kind="\${arg#--crate-type=}" ;;
    --out-dir) next=dir ;;
    --out-dir=*) dir="\${arg#--out-dir=}" ;;
    --emit=*link*) link=yes ;;
    --test) test=yes ;;
    split-debuginfo=unpacked|-Csplit-debuginfo=unpacked) : ;;
    *split-debuginfo*) custom=yes ;;
  esac
done
case "$dir" in
  "$CARGO_TARGET_DIR/"*)
    if [ "$1" = "$RUSTC" ] && [ -z "$test$custom" ] && [ "$link" = yes ]; then
      case "$kind" in lib|rlib) exec "$@" -Csplit-debuginfo=packed ;; esac
    fi ;;
esac
exec "$@"
`;

// Each compiler root reuses one immutable native build input. A new run
// publishes only its own complete helper, even when another generation wins.
export function selectedRlibCompiler(compilerRoot,directory) {
  const entry=join(compilerRoot,'rlib-compiler-'+hash(rlibCompiler));
  if(!existsSync(entry)){
    const local=join(directory,'rlib-compiler');
    writeFileSync(local,rlibCompiler,{flag:'wx',mode:0o700});
    try {linkSync(local,entry);}
    catch(error){if(error.code!=='EEXIST')throw error;}
    finally {unlinkSync(local);}
  }
  const stat=lstatSync(entry);
  demand(realpathSync(entry)===entry&&stat.isFile()&&stat.uid===process.getuid()&&
    (stat.mode&0o777)===0o700&&readFileSync(entry,'utf8')===rlibCompiler,
    'managed rlib compiler input changed');
  return entry;
}

export function nextestDebugPlan(metadata,cargoArgs,root,environment) {
  const untouched={config:[],targets:[]};
  if(Object.entries(environment).some(([k,v])=>k==='RUSTFLAGS'||k.startsWith('CARGO_PROFILE_')||k.includes('RUSTFLAGS')||v&&/RUSTC.*WRAPPER/.test(k))||
      configuredCargoPolicy(root,environment,/debug|rustflags|rustc.*wrapper|include|\\[uU]/i))return untouched;
  const packages=metadata.packages,workspace=new Set(metadata.workspace_members);
  const selected=new Set();
  if(cargoArgs.includes('--workspace'))for(const id of workspace)selected.add(id);
  else {
    for(let i=0;i<cargoArgs.length;i++)if(cargoArgs[i]==='-p'){
      const name=cargoArgs[++i];
      const candidates=packages.filter(p=>workspace.has(p.id)&&p.name===name);
      if(candidates.length!==1)return untouched;
      selected.add(candidates[0].id);
    }
  }
  if(!selected.size)return untouched;
  const targets=[];
  for(const pkg of packages)for(const t of pkg.targets){
    if(typeof t.name!=='string'||!isAbsolute(t.src_path??'')||t.kind?.length!==1)continue;
    const kind=t.kind[0];
    const selectedTest=selected.has(pkg.id)&&t.test&&['lib','bin','test'].includes(kind);
    if(selectedTest||['proc-macro','custom-build'].includes(kind))
      targets.push({id:pkg.id,name:t.name,source:t.src_path,manifest:pkg.manifest_path,kind});
  }
  return {config:[],targets,packRlibs:true};
}

export function selectArtifact(stdout,pkg,external) {
  const messages=stdout.trim().split('\n').filter(Boolean).map(line=>JSON.parse(line));
  const finished=messages.filter(m=>m.reason==='build-finished');
  demand(finished.length===1&&finished[0].success===true,'installed prerequisite build did not finish successfully');
  const artifacts=messages.filter(m=>m.reason==='compiler-artifact'&&m.executable);
  demand(artifacts.length===1,'installed prerequisite needs exactly one executable artifact');
  const artifact=artifacts[0],target=pkg.targets.find(t=>t.name==='keelume'&&t.kind.length===1&&t.kind[0]==='bin');
  demand(target&&artifact.package_id===pkg.id&&artifact.manifest_path===pkg.manifest_path&&
    artifact.target.name===target.name&&artifact.target.src_path===target.src_path&&
    JSON.stringify(artifact.target.kind)===JSON.stringify(target.kind),'installed artifact is not this workspace keelume-cli/keelume target');
  demand(artifact.profile.test===false&&artifact.profile.debug_assertions===false&&artifact.profile.opt_level==='3','installed artifact is not the required release profile');
  const expected=join(external,PIN.host,'release/keelume');
  demand(isAbsolute(artifact.executable)&&artifact.executable===expected&&realpathSync(expected)===expected,'installed artifact is not the exact external release output');
  return artifact;
}

export function prepareProductCompiler(external,path=null,runRoot=external) {
  path??=join(producerDirectory(runRoot,'product-compiler-'),'compiler.json');
  return withProducerReport(path,{kind:'product-compiler'},report=>{
  demand(Number(process.versions.node.split('.')[0])>=22,'installed prerequisite requires Node.js 22+');
  demand(external&&isAbsolute(external),'installed prerequisite needs absolute CARGO_TARGET_DIR');
  assertRunnerBuildPath(external);mkdirSync(external,{recursive:true,mode:0o700});
  external=realpathSync(external);assertRunnerBuildPath(external);
  const sysroot=producerCommand(report,'rustc',[`+${PIN.release}`,'--print','sysroot']).stdout.trim();
  const compilerPath=realpathSync(join(sysroot,'bin/rustc'));
  const compilerDigest=fileHash(compilerPath),outputRoot=external;
  external=productTarget(outputRoot,compilerDigest);assertRunnerBuildPath(external);
  mkdirSync(external,{recursive:true,mode:0o700});assertRunnerBuildPath(external);
  demand(realpathSync(external)===external,'reserved product target must not be redirected');
  const environment=productEnvironment(external,compilerPath);
  const version=producerCommand(report,compilerPath,['-vV'],{env:environment});
  for(const [key,value] of [['release',PIN.release],['commit-hash',PIN.commit],['host',PIN.host]])
    demand(version.stdout.includes(`${key}: ${value}`),`installed prerequisite compiler mismatch: ${key}`);
  const compiler={...PIN,path:compilerPath,version:version.stdout,digest:compilerDigest};
  report.compiler=compiler;
  return {compiler,environment,external,outputRoot,runRoot,report:path};
  });
}

// Keep the selected schema-1 export at its exact native location. The test
// generation has a separate target which can be reused after the last reader.
export function standaloneInstalledInputs(output,path,report,source) {
  const directory=dirname(path),runRoot=output.runRoot;
  const outputRoot=mkdtempSync(join(output.buildRoot,'standalone-export-'));
  if(process.platform!=='darwin')
    return {outputRoot,options:{directory,runRoot,source}};
  const compiler=prepareProductCompiler(outputRoot,join(directory,'compiler.json'),runRoot);
  const run=startStandaloneCargo(path,report,output.buildRoot,compiler.compiler.digest,compiler.external,
    join(compiler.external,PIN.host,'release/keelume'));
  save(path,report);
  const options={directory,runRoot,source,compiler,cargoOutputGeneration:run.reference,inputClaimFd:run.readerFd};
  const testEnv={...privateIncrementalDefault(ROOT,process.env,output.kind),
    CARGO_TARGET_DIR:run.reference.target,CARGO_BUILD_BUILD_DIR:run.reference.target};
  return {outputRoot,options,run,testEnv};
}

export function prepareInstalledBinary(output,observed=null) {
  const runRoot=observed?.runRoot??observed?.compiler?.runRoot??output;
  const directory=observed?.directory??producerDirectory(runRoot,'installed-pilot-');
  const reportPath=join(directory,'preparation.json');
  const result=withProducerReport(reportPath,{kind:'installed-prerequisite'},report=>{
  const compilerReport=observed?.compiler?.report??join(directory,'compiler.json');
  report.producer_reports.push(compilerReport);
  const prepared=observed?.compiler??prepareProductCompiler(output,compilerReport,runRoot);
  const {compiler,environment,external,outputRoot}=prepared;
  const source=observed?.source??sourceIdentity();
  report.source=source;
  const meta=JSON.parse(producerCommand(report,'cargo',[`+${PIN.release}`,'metadata','--offline','--locked','--no-deps','--format-version','1'],{env:environment,echoStdout:false}).stdout);
  const packages=meta.packages.filter(p=>p.name==='keelume-cli'&&p.manifest_path===join(ROOT,'crates/keelume-cli/Cargo.toml')&&meta.workspace_members.includes(p.id));
  demand(packages.length===1,'installed prerequisite missing unique workspace keelume-cli');
  const build=producerCommand(report,'cargo',[`+${PIN.release}`,'build','--offline','--locked','--release','-p','keelume-cli','--bin','keelume','--target',PIN.host,'--message-format=json'],{env:environment,log:join(directory,'build'),echoStdout:false,allowFailure:true,cargoOutputGeneration:prepared.build_generation??observed?.cargoOutputGeneration,inputClaimFd:observed?.inputClaimFd??null});
  demand(build.status===0&&commandCompleted(build),'installed prerequisite Cargo build failed; see '+directory);
  const artifact=selectArtifact(build.stdout,packages[0],external),after=sourceIdentity();
  demand(source.commit===after.commit&&source.digest===after.digest,'installed prerequisite source/HEAD changed during build');
  demand(fileHash(compiler.path)===compiler.digest,'installed prerequisite compiler changed during build');
  // Record inherited Cargo/Rust controls without disclosing credential values.
  const effective={...process.env,...environment};
  const environment_inputs=Object.fromEntries(Object.entries(effective).filter(([key])=>/^(CARGO_|RUST|KEELUME_ARCH_)/.test(key)).sort(([a],[b])=>a.localeCompare(b)).map(([key,value])=>[key,value===null?null:hash(value)]));
  const receipt={schema_version:prepared.build_generation?2:1,
    ...(prepared.build_generation?{build_generation:prepared.build_generation}:{}),source_root:ROOT,source,output_root:outputRoot,run_root:runRoot,external,compiler,environment,environment_inputs,artifact,
    binary_digest:fileHash(artifact.executable),build:{...build,stdout:undefined,stderr:undefined},
    required_originals:[...artifactReferences(report.original_paths),...producerOriginals(compilerReport)]};
  const path=join(directory,'build-receipt.json'),receiptDigest=publishBuildReceipt(path,receipt);
  report.original_paths.push(path);
  const env={...environment,KEELUME_V01_BIN:artifact.executable,KEELUME_V01_BIN_SHA256:receipt.binary_digest,
    KEELUME_V01_BUILD_RECEIPT:path,KEELUME_V01_BUILD_RECEIPT_SHA256:receiptDigest};
  verifyInstalledBinary(env);
  return {directory,receipt:path,receipt_digest:env.KEELUME_V01_BUILD_RECEIPT_SHA256,binary:artifact.executable,binary_digest:receipt.binary_digest,build:receipt.build,
    env};
  });
  return {...result,report:reportPath,required_originals:producerOriginals(reportPath)};
}

export function withInstalledBinary(env,use) {
  const binary=env.KEELUME_V01_BIN,path=env.KEELUME_V01_BUILD_RECEIPT;
  demand(binary&&isAbsolute(binary)&&path&&isAbsolute(path),'installed pilot requires explicit absolute binary and build receipt');
  const receipt=readBoundBuildReceipt(path,env.KEELUME_V01_BUILD_RECEIPT_SHA256,'installed build receipt digest missing/mismatch');
  demand(/^[a-f0-9]{64}$/.test(env.KEELUME_V01_BIN_SHA256||''),'installed input binary digest missing');
  const compilerRoot=productTarget(receipt.output_root,receipt.compiler.digest);
  const verify=()=>verifyInstalledReceipt(env,binary,receipt,compilerRoot,use);
  return receipt.schema_version===2?withBuildGeneration(receipt.build_generation,compilerRoot,verify):verify();
}

function verifyInstalledReceipt(env,binary,receipt,compilerRoot,use) {
  const source=sourceIdentity();
  demand([1,2].includes(receipt.schema_version)&&receipt.source_root===ROOT&&receipt.source.commit===source.commit&&receipt.source.digest===source.digest&&
    JSON.stringify(receipt.source.files)===JSON.stringify(source.files),'installed build source/HEAD/input closure mismatch');
  demand(isAbsolute(receipt.external)&&realpathSync(receipt.external)===receipt.external&&
    assertRunnerBuildPath(receipt.external),'installed build target is not a legal physical build path');
  demand(isAbsolute(receipt.output_root)&&realpathSync(receipt.output_root)===receipt.output_root&&
    assertRunnerBuildPath(receipt.output_root)&&
    receipt.external===(receipt.schema_version===2?receipt.build_generation.target:compilerRoot)&&receipt.environment.CARGO_TARGET_DIR===receipt.external&&
    receipt.environment.CARGO_BUILD_BUILD_DIR===receipt.external,
    'installed build must use the reserved compiler-bound product target, not ambient artifacts');
  demand(binary===join(receipt.external,PIN.host,'release/keelume')&&binary===receipt.artifact.executable&&realpathSync(binary)===binary,'installed binary is not the receipt exact external release artifact');
  demand(receipt.build.status===0&&commandCompleted(receipt.build)&&receipt.build.program==='cargo'&&receipt.build.cwd===ROOT&&
    JSON.stringify(receipt.build.args)===JSON.stringify([`+${PIN.release}`,'build','--offline','--locked','--release','-p','keelume-cli','--bin','keelume','--target',PIN.host,'--message-format=json']), 'installed receipt is not a successful pinned release build');
  demand(receipt.compiler.release===PIN.release&&receipt.compiler.commit===PIN.commit&&receipt.compiler.host===PIN.host&&fileHash(receipt.compiler.path)===receipt.compiler.digest,'installed receipt compiler mismatch');
  demand(receipt.environment.RUSTC===receipt.compiler.path&&receipt.environment.CARGO_BUILD_RUSTC===null&&
    receipt.environment.RUSTC_BOOTSTRAP===null&&receipt.environment.RUSTC_WRAPPER===''&&receipt.environment.RUSTC_WORKSPACE_WRAPPER==='',
    'installed receipt did not bind ordinary Cargo to its verified compiler without analysis wrappers');
  demand(receipt.binary_digest===env.KEELUME_V01_BIN_SHA256&&fileHash(binary)===receipt.binary_digest,'installed input binary digest mismatch');
  return use({binary,digest:receipt.binary_digest});
}

export function verifyInstalledBinary(env=process.env) {
  return withInstalledBinary(env,verified=>verified);
}

const pilotCase='installed_ordinary_project_contract';

export function verifyInstalledPilot(result) {
  demand(result.status===0&&commandCompleted(result),'installed pilot command failed or capture is incomplete');
  const lines=result.stdout.split(/\r?\n/);
  const tests=lines.filter(line=>/^test .+ \.\.\. /.test(line));
  const summaries=lines.filter(line=>line.startsWith('test result:'));
  demand(tests.length===1&&tests[0]==='test '+pilotCase+' ... ok'&&summaries.length===1&&
    /^test result: ok\. 1 passed; 0 failed; 0 ignored; 0 measured; \d+ filtered out; finished in .+$/.test(summaries[0]),
    'installed pilot requires exactly one completed '+pilotCase);
}

if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)) {
  try {
    if(process.argv[2]==='verify'&&process.argv.length===3) console.log(JSON.stringify(verifyInstalledBinary()));
    else {
      demand(process.argv[2]==='pilot'&&process.argv.length===3,'usage: node tools/architecture/installed-binary.mjs pilot|verify');
      const output=prepareRunnerOutput();
      const directory=producerDirectory(output.runRoot,'installed-pilot-');
      const path=join(directory,'pilot-summary.json'),source=sourceIdentity();
      let standalone;
      try {
        const summary=withProducerReport(path,{kind:'installed-pilot',source},report=>{
          report.producer_reports.push(join(directory,'preparation.json'));
          standalone=standaloneInstalledInputs(output,path,report,source);
          const prepared=prepareInstalledBinary(standalone.outputRoot,standalone.options);
          const {env,required_originals,...publicPrepared}=prepared;
          Object.assign(report,publicPrepared);
          console.error('\ninstalled prerequisite: '+prepared.receipt);
          const test=producerCommand(report,'cargo',[`+${PIN.release}`,'test','--offline','--locked','-p','keelume-v01-harness','--test','installed_v01_pilot_contract',...(standalone.run?['--message-format=json']:[]),'--','--ignored','--exact',pilotCase,'--color=never'],{env:{...env,...standalone.testEnv},log:join(directory,'pilot'),allowFailure:true,cargoOutputGeneration:standalone.run?.reference,inputClaimFd:standalone.run?.readerFd??null});
          report.test={...test,stdout:undefined,stderr:undefined};
          verifyInstalledPilot(test);
          verifyInstalledBinary(env);return report;
        },report=>bindStandaloneTerminal(standalone?.run,report));
        const run=standalone?.run;standalone=null;
        const cargo_output_retirement=run?finishStandaloneCargo(path,run):undefined;
        console.log(JSON.stringify({...summary,cargo_output_retirement}));
      } finally {
        if(standalone?.run)console.error(JSON.stringify(finishStandaloneCargo(path,standalone.run)));
        console.error('\ninstalled pilot report: '+path);}
    }
  } catch(error) {console.error(error.stack||error.message);process.exitCode=1;}
}
