import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,mkdirSync,writeFileSync,realpathSync,rmSync,existsSync,readdirSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join,dirname} from 'node:path';
import {ROOT,PIN,sourceIdentity,save,fileHash,execute} from './runner.mjs';
import {nextestDebugPlan,privateIncrementalDefault,selectArtifact,verifyInstalledBinary,productEnvironment,productTarget} from './installed-binary.mjs';

// Synthetic bytes isolate identity rejection; only the separately executed
// real Cargo build + full installed pilot can establish product behavior.
function fixture(t) {
  const outputRoot=realpathSync(mkdtempSync(join(tmpdir(),'keelume-installed-negative-')));
  t.after(()=>rmSync(outputRoot,{recursive:true,force:true}));
  const compiler=join(outputRoot,'rustc');writeFileSync(compiler,'fixture compiler');
  const external=productTarget(outputRoot,fileHash(compiler));
  const binary=join(external,PIN.host,'release/keelume');mkdirSync(join(external,PIN.host,'release'),{recursive:true});
  writeFileSync(binary,'fixture binary');
  const pkg={id:'path+file://'+ROOT+'/crates/keelume-cli#0.1.0',manifest_path:join(ROOT,'crates/keelume-cli/Cargo.toml'),targets:[{name:'keelume',kind:['bin'],src_path:join(ROOT,'crates/keelume-cli/src/main.rs')}]};
  const artifact={reason:'compiler-artifact',package_id:pkg.id,manifest_path:pkg.manifest_path,target:pkg.targets[0],profile:{test:false,debug_assertions:false,opt_level:'3'},executable:binary,fresh:true};
  const receipt={schema_version:1,source_root:ROOT,source:sourceIdentity(),output_root:outputRoot,external,
    compiler:{...PIN,path:compiler,digest:fileHash(compiler)},environment:productEnvironment(external,compiler),artifact,binary_digest:fileHash(binary),
    build:{program:'cargo',cwd:ROOT,status:0,args:[`+${PIN.release}`,'build','--offline','--locked','--release','-p','keelume-cli','--bin','keelume','--target',PIN.host,'--message-format=json']}};
  const path=join(external,'receipt.json'),env={KEELUME_V01_BIN:binary,KEELUME_V01_BIN_SHA256:receipt.binary_digest,KEELUME_V01_BUILD_RECEIPT:path};
  const publish=()=>{save(path,receipt);env.KEELUME_V01_BUILD_RECEIPT_SHA256=fileHash(path);};publish();
  const output=(rows=[artifact,{reason:'build-finished',success:true}])=>rows.map(r=>JSON.stringify(r)).join('\n');
  return {external,binary,pkg,artifact,receipt,env,publish,output};
}

test('exact current release artifact permits legal Cargo fresh reuse',t=>{
  const f=fixture(t);assert.equal(selectArtifact(f.output(),f.pkg,f.external).executable,f.binary);
  assert.deepEqual(verifyInstalledBinary(f.env),{binary:f.binary,digest:f.receipt.binary_digest});
});

for(const [name,mutate] of [
  ['no executable',(f)=>[]],
  ['duplicate executable',(f)=>[f.artifact,f.artifact]],
  ['foreign package',(f)=>[{...f.artifact,package_id:'foreign'}]],
  ['foreign manifest',(f)=>[{...f.artifact,manifest_path:'/foreign/Cargo.toml'}]],
  ['foreign source',(f)=>[{...f.artifact,target:{...f.artifact.target,src_path:'/foreign/main.rs'}}]],
  ['debug artifact',(f)=>[{...f.artifact,profile:{...f.artifact.profile,debug_assertions:true}}]],
  ['test artifact',(f)=>[{...f.artifact,profile:{...f.artifact.profile,test:true}}]],
  ['relative binary',(f)=>[{...f.artifact,executable:'target/release/keelume'}]],
  ['other output',(f)=>[{...f.artifact,executable:'/old/release/keelume'}]],
]) test('Cargo artifact rejects '+name,t=>{
  const f=fixture(t);assert.throws(()=>selectArtifact(f.output([...mutate(f),{reason:'build-finished',success:true}]),f.pkg,f.external));
});
for(const finished of [[],[{reason:'build-finished',success:false}],[{reason:'build-finished',success:true},{reason:'build-finished',success:true}]])
  test('Cargo completion rejects '+JSON.stringify(finished),t=>{const f=fixture(t);assert.throws(()=>selectArtifact(f.output([f.artifact,...finished]),f.pkg,f.external));});

for(const [name,mutate] of [
  ['missing binary',f=>delete f.env.KEELUME_V01_BIN],
  ['relative binary',f=>f.env.KEELUME_V01_BIN='target/release/keelume'],
  ['absent binary',f=>rmSync(f.binary)],
  ['foreign existing binary',f=>{const p=join(f.external,'other-keelume');writeFileSync(p,'fixture binary');f.env.KEELUME_V01_BIN=p;}],
  ['missing receipt',f=>delete f.env.KEELUME_V01_BUILD_RECEIPT],
  ['absent receipt',f=>rmSync(f.env.KEELUME_V01_BUILD_RECEIPT)],
  ['missing receipt hash',f=>delete f.env.KEELUME_V01_BUILD_RECEIPT_SHA256],
  ['missing binary hash',f=>delete f.env.KEELUME_V01_BIN_SHA256],
  ['receipt tamper',f=>writeFileSync(f.env.KEELUME_V01_BUILD_RECEIPT,'{}')],
  ['old binary bytes',f=>writeFileSync(f.binary,'old governor binary')],
  ['input digest drift',f=>f.env.KEELUME_V01_BIN_SHA256='0'.repeat(64)],
  ['source digest drift',f=>{f.receipt.source.digest='0'.repeat(64);f.publish();}],
  ['source input drift',f=>{f.receipt.source.files.pop();f.publish();}],
  ['HEAD drift',f=>{f.receipt.source.commit='0'.repeat(40);f.publish();}],
  ['foreign checkout',f=>{f.receipt.source_root='/foreign';f.publish();}],
  ['failed build',f=>{f.receipt.build.status=1;f.publish();}],
  ['wrong build target',f=>{f.receipt.build.args[f.receipt.build.args.indexOf('--target')+1]='foreign';f.publish();}],
  ['compiler drift',f=>{writeFileSync(f.receipt.compiler.path,'changed compiler');}],
  ['unbound compiler',f=>{f.receipt.environment.RUSTC=null;f.publish();}],
  ['unreserved output root',f=>{f.receipt.output_root=f.external;f.publish();}],
  ['unreserved build directory',f=>{f.receipt.environment.CARGO_BUILD_BUILD_DIR=f.receipt.output_root;f.publish();}],
]) test('installed verifier rejects '+name,t=>{const f=fixture(t);mutate(f);assert.throws(()=>verifyInstalledBinary(f.env));});

test('ordinary product subprocess removes bootstrap and analysis environment',()=>{
  const previous={RUSTC_BOOTSTRAP:process.env.RUSTC_BOOTSTRAP,RUSTC:process.env.RUSTC,RUSTC_WRAPPER:process.env.RUSTC_WRAPPER,RUSTC_WORKSPACE_WRAPPER:process.env.RUSTC_WORKSPACE_WRAPPER,KEELUME_ARCH_RUN:process.env.KEELUME_ARCH_RUN};
  try {
    Object.assign(process.env,{RUSTC_BOOTSTRAP:'1',RUSTC:'/wrong/rustc',RUSTC_WRAPPER:'/wrong/wrapper',RUSTC_WORKSPACE_WRAPPER:'/wrong/workspace-wrapper',KEELUME_ARCH_RUN:'old-nonce'});
    const output=execute(process.execPath,['-e','process.stdout.write(JSON.stringify(Object.fromEntries(Object.entries(process.env).filter(([k])=>k.startsWith("RUSTC")||k.startsWith("KEELUME_ARCH_")))))'],{env:productEnvironment('/private/tmp/explicit-unused-target','/private/tmp/verified-compiler')});
    assert.deepEqual(JSON.parse(output.stdout),{RUSTC:'/private/tmp/verified-compiler',RUSTC_WRAPPER:'',RUSTC_WORKSPACE_WRAPPER:''});
  } finally {for(const [key,value] of Object.entries(previous)) if(value===undefined) delete process.env[key];else process.env[key]=value;}
});

for(const override of ['CARGO_BUILD_RUSTC','build.rustc']) test('real build/test pins compiler despite '+override,t=>{
  const directory=realpathSync(mkdtempSync(join(tmpdir(),'keelume-installed-compiler-')));
  t.after(()=>rmSync(directory,{recursive:true,force:true}));
  const root=join(directory,'source');mkdirSync(root);
  const external=join(directory,'target'),sysroot=execute('rustc',[`+${PIN.release}`,'--print','sysroot']).stdout.trim();
  const compiler=realpathSync(join(sysroot,'bin/rustc')),environment=productEnvironment(external,compiler);
  const version=execute(compiler,['-vV'],{env:environment}).stdout;
  for(const [key,value] of [['release',PIN.release],['commit-hash',PIN.commit],['host',PIN.host]]) assert.ok(version.includes(`${key}: ${value}`));
  writeFileSync(join(root,'Cargo.toml'),'[package]\nname="keelume-cli"\nversion="0.0.0"\nedition="2024"\n[[bin]]\nname="keelume"\npath="main.rs"\n');
  writeFileSync(join(root,'Cargo.lock'),'version=4\n[[package]]\nname="keelume-cli"\nversion="0.0.0"\n');
  writeFileSync(join(root,'main.rs'),'fn main() { println!("{}", cfg!(injected_compiler)); }\n#[test] fn compiler_is_pinned() { assert!(!cfg!(injected_compiler)); }\n');
  const wrapper=join(directory,'inject-compiler.mjs'),marker=join(directory,'wrapper-invoked');
  writeFileSync(wrapper,`#!${process.execPath}\nimport {spawnSync} from 'node:child_process';\nimport {writeFileSync} from 'node:fs';\nconst args=process.argv.slice(2);\nif(args[args.indexOf('--crate-name')+1]==='keelume'){args.push('--cfg=injected_compiler');writeFileSync(${JSON.stringify(marker)},'invoked');}\nconst result=spawnSync(${JSON.stringify(compiler)},args,{stdio:'inherit'});\nprocess.exit(result.status??1);\n`,{mode:0o700});
  if(override==='build.rustc') {mkdirSync(join(root,'.cargo'));writeFileSync(join(root,'.cargo/config.toml'),`[build]\nrustc=${JSON.stringify(wrapper)}\nbuild-dir=${JSON.stringify(external)}\n`);}
  const ambient=override==='CARGO_BUILD_RUSTC'?{CARGO_BUILD_RUSTC:wrapper,CARGO_BUILD_BUILD_DIR:external}:{};
  const command=[`+${PIN.release}`,'build','--offline','--locked','--release','-p','keelume-cli','--bin','keelume','--target',PIN.host,'--message-format=json'];
  // Positive control proves the configured override really changes executable
  // behavior; the guarded run must not merely have a reassuring env string.
  const controlEnv={...environment,RUSTC:null,...ambient};
  const control=execute('cargo',command,{cwd:root,env:controlEnv});
  const pkg=JSON.parse(execute('cargo',[`+${PIN.release}`,'metadata','--offline','--locked','--no-deps','--format-version','1'],{cwd:root,env:environment}).stdout).packages[0];
  const controlArtifact=selectArtifact(control.stdout,pkg,external);
  assert.equal(execute(controlArtifact.executable,[],{cwd:root}).stdout.trim(),'true');
  assert.ok(existsSync(marker));rmSync(marker);
  const guardedTarget=productTarget(external,fileHash(compiler));
  const guardedEnv={...ambient,...productEnvironment(guardedTarget,compiler)};
  const guarded=execute('cargo',command,{cwd:root,env:guardedEnv});
  const artifact=selectArtifact(guarded.stdout,pkg,guardedTarget);
  t.diagnostic(JSON.stringify({override,guarded_artifact_fresh:artifact.fresh,guarded_wrapper_invoked:existsSync(marker),compiler:guardedEnv.RUSTC}));
  assert.equal(execute(artifact.executable,[],{cwd:root}).stdout.trim(),'false');
  assert.equal(existsSync(marker),false);
  const fingerprintDirectory=join(guardedTarget,PIN.host,'release/.fingerprint');
  assert.ok(readdirSync(fingerprintDirectory).some(name=>name.startsWith('keelume-cli-')),'Cargo fingerprints are inside the reserved build directory');
  assert.notEqual(controlArtifact.executable,artifact.executable);
  assert.equal(execute(controlArtifact.executable,[],{cwd:root}).stdout.trim(),'true','general target pollution remains present but is not consumed');
  const repeat=execute('cargo',command,{cwd:root,env:guardedEnv});
  const repeatedArtifact=selectArtifact(repeat.stdout,pkg,guardedTarget);
  assert.equal(repeatedArtifact.fresh,true);
  assert.equal(repeatedArtifact.executable,artifact.executable);
  assert.equal(execute(repeatedArtifact.executable,[],{cwd:root}).stdout.trim(),'false');
  assert.equal(existsSync(marker),false);
  const tested=execute('cargo',[`+${PIN.release}`,'test','--offline','--locked','--target',PIN.host],{cwd:root,env:guardedEnv});
  assert.match(tested.stdout,/1 passed; 0 failed/);assert.equal(existsSync(marker),false);
  t.diagnostic(JSON.stringify({override,build_dir_override:override==='build.rustc'?'build.build-dir':'CARGO_BUILD_BUILD_DIR',compiler,compiler_digest:fileHash(compiler),control_output:'true',guarded_output:'false',repeat_output:'false',repeat_fresh:repeatedArtifact.fresh,guarded_build_directory:guardedEnv.CARGO_BUILD_BUILD_DIR,fingerprint_directory:fingerprintDirectory,guarded_binary_digest:fileHash(artifact.executable),control_build_ms:control.elapsed_ms,guarded_build_ms:guarded.elapsed_ms,repeat_build_ms:repeat.elapsed_ms,test_ms:tested.elapsed_ms}));
});

test('the same installed receipt verifier accepts only the exact prepared private build root',async()=>{
  // Synthetic artifact identity control; real installed-copy remains separate.
  const {copyFileSync}=await import('node:fs'),{pathToFileURL}=await import('node:url');
  const parent=realpathSync(mkdtempSync(join(tmpdir(),'keelume-private-receipt-'))),root=join(parent,'project');
  mkdirSync(join(root,'tools/architecture'),{recursive:true});
  for(const name of ['installed-binary.mjs','runner.mjs','verification.mjs','retention.mjs'])
    copyFileSync(join(ROOT,'tools/architecture',name),join(root,'tools/architecture',name));
  const git=(...args)=>execute('git',args,{cwd:root});
  git('init','-q');git('config','user.name','Receipt fixture');git('config','user.email','fixture@example.invalid');
  git('add','.');git('commit','-qm','copied receipt consumer');
  const local=await import(pathToFileURL(join(root,'tools/architecture/installed-binary.mjs')));
  const acquisition=await import(pathToFileURL(join(root,'tools/architecture/runner.mjs')));
  const output=acquisition.prepareRunnerOutput({},root),compiler=join(parent,'compiler');
  writeFileSync(compiler,'synthetic compiler');
  const compilerDigest=fileHash(compiler),external=local.productTarget(output.buildRoot,compilerDigest);
  const binary=join(external,PIN.host,'release/keelume');mkdirSync(dirname(binary),{recursive:true});
  writeFileSync(binary,'synthetic product artifact');
  const artifact={package_id:'fixture',manifest_path:join(root,'crates/keelume-cli/Cargo.toml'),
    target:{name:'keelume',kind:['bin'],src_path:join(root,'crates/keelume-cli/src/main.rs')},
    profile:{test:false,debug_assertions:false,opt_level:'3'},executable:binary};
  const receipt={schema_version:1,source_root:root,source:acquisition.sourceIdentity(),output_root:output.buildRoot,
    run_root:output.runRoot,external,compiler:{...PIN,path:compiler,digest:compilerDigest},
    environment:local.productEnvironment(external,compiler),artifact,binary_digest:fileHash(binary),
    build:{program:'cargo',cwd:root,status:0,args:['+'+PIN.release,'build','--offline','--locked','--release',
      '-p','keelume-cli','--bin','keelume','--target',PIN.host,'--message-format=json']}};
  const path=join(parent,'receipt.json'),env={KEELUME_V01_BIN:binary,KEELUME_V01_BIN_SHA256:receipt.binary_digest,
    KEELUME_V01_BUILD_RECEIPT:path};
  const publish=()=>{save(path,receipt);env.KEELUME_V01_BUILD_RECEIPT_SHA256=fileHash(path);};publish();
  assert.equal(local.verifyInstalledBinary(env).binary,binary);
  const originalBuild=structuredClone(receipt.build);
  receipt.build={...originalBuild,capture_complete:false,error:'controlled raw capture failure'};publish();
  assert.throws(()=>local.verifyInstalledBinary(env),/successful pinned release build/);
  receipt.build={...originalBuild,capture_complete:true,diagnostic_complete:false,diagnostic_error:'EPIPE'};publish();
  assert.equal(local.verifyInstalledBinary(env).binary,binary);
  receipt.build=originalBuild;
  receipt.output_root=output.runRoot;publish();assert.throws(()=>local.verifyInstalledBinary(env));
});

test('private incremental default respects the native Cargo owner and selected output',t=>{
  const fixture=realpathSync(mkdtempSync(join(tmpdir(),'private-cargo-default-')));
  t.after(()=>rmSync(fixture,{recursive:true,force:true}));
  const root=join(fixture,'project'),home=join(fixture,'cargo-home');
  mkdirSync(root);mkdirSync(home);
  const env={CARGO_HOME:home};
  assert.deepEqual(privateIncrementalDefault(root,env,'project_private'),{CARGO_INCREMENTAL:'0'});
  for(const overrides of [{CARGO_INCREMENTAL:'1'},{CARGO_TARGET_DIR:root},
      {CARGO_PROFILE_DEV_INCREMENTAL:'true'},{RUSTFLAGS:'-Cdebuginfo=2'}])
    assert.deepEqual(privateIncrementalDefault(root,{...env,...overrides},'project_private'),{});
  assert.deepEqual(privateIncrementalDefault(root,env,'external'),{});
  writeFileSync(join(root,'Cargo.toml'),'[profile.test]\nincremental = true\n');
  assert.deepEqual(privateIncrementalDefault(root,env,'project_private'),{});
  writeFileSync(join(root,'Cargo.toml'),'[workspace]\n');
  writeFileSync(join(home,'config.toml'),'[build]\nincremental = true\n');
  assert.deepEqual(privateIncrementalDefault(root,env,'project_private'),{});
});

test('nextest debug policy binds selected images and honors explicit compiler settings',t=>{
  const fixture=realpathSync(mkdtempSync(join(tmpdir(),'nextest-debug-policy-')));
  t.after(()=>rmSync(fixture,{recursive:true,force:true}));
  const root=join(fixture,'project'),home=join(fixture,'cargo-home'),env={CARGO_HOME:home};
  mkdirSync(root);mkdirSync(home);
  const pkg=(name,kind)=>({id:name,name,manifest_path:join(root,name,'Cargo.toml'),
    targets:[{name,kind:[kind],test:true,src_path:join(root,name,'src.rs')}]});
  const app=pkg('app','lib'),library=pkg('helper','lib'),macro=pkg('maker','proc-macro'),script=pkg('build','custom-build');
  const metadata={packages:[app,library,macro,script],workspace_members:[app.id,library.id]};
  const select=(args=['-p','app','--lib'],e=env)=>nextestDebugPlan(metadata,args,root,e);
  assert.equal(select().packRlibs,true);
  assert.deepEqual(select().targets.map(t=>t.id),[app.id,macro.id,script.id]);
  assert.deepEqual(select(['--workspace','--all-targets']).targets.map(t=>t.id),[app.id,library.id,macro.id,script.id]);
  assert.deepEqual(select(['-p','unknown']),{config:[],targets:[]});
  for(const override of [{CARGO_PROFILE_TEST_SPLIT_DEBUGINFO:'unpacked'},{RUSTFLAGS:'-g'},{RUSTC_WRAPPER:'/opt/custom'}])
    assert.deepEqual(select(undefined,{...env,...override}),{config:[],targets:[]});
  writeFileSync(join(root,'Cargo.toml'),'[profile.test]\nsplit-debuginfo="unpacked"\n');
  assert.deepEqual(select(),{config:[],targets:[]});
  writeFileSync(join(root,'Cargo.toml'),'[workspace]\n');
  writeFileSync(join(home,'config.toml'),'[build]\n');
  assert.deepEqual(select(),{config:[],targets:[]});
});
