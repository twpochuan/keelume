import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawn,spawnSync} from 'node:child_process';
import {once} from 'node:events';
import {closeSync, fstatSync, lstatSync, mkdirSync, mkdtempSync, openSync, readFileSync, realpathSync, renameSync, rmSync, rmdirSync, unlinkSync, writeFileSync, writeSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {createInterface} from 'node:readline';
import test from 'node:test';
import {createRunGeneration, acquireRunGeneration, sealRunGeneration, nextestBuildMessages, cargoOutputReceiver,
  appendParserInput, bindRunOutcome, capturedStreamIdentity, changeNativeSource, createParserInputs,
  readCapturedStream, retirePublishedParserInputs} from './retention.mjs';
import {verificationOutcomeRecord} from './verification.mjs';

function failedCapture(t, commandStatus = 1) {
  const directory = realpathSync(mkdtempSync(join(tmpdir(),'native-source-disposition-')));
  t.after(() => rmSync(directory,{recursive:true}));
  const path = join(directory,'verification.json');
  const owner = createRunGeneration(join(directory,'retention.control'));
  const writer = createParserInputs(directory,owner.reference);
  appendParserInput(writer,join(directory,'parser'),Buffer.from('private request')).native_complete = true;
  closeSync(writer.fd);
  const steps = [], raw_artifacts = [];
  for (const [name,status] of [['compiler',0],['command',commandStatus]]) {
    const log = join(directory,name), captured_streams = {};
    for (const role of ['stdout','stderr']) {
      const file = log + '.' + role, fd = openSync(file,'wx+',0o600);
      writeFileSync(fd,name + '-' + role);
      const {member} = readCapturedStream(file,capturedStreamIdentity(fd));
      closeSync(fd);
      captured_streams[role] = member;
      raw_artifacts.push({path:file,digest:member.digest,bytes:member.bytes});
    }
    steps.push({status,log,captured_streams,context:{run:path}});
  }
  const fd = openSync(path,'wx+',0o600), st = fstatSync(fd,{bigint:true});
  const hash = bytes => createHash('sha256').update(bytes).digest('hex');
  const report = {schema_version:3, kind:'verification-run', started_at_ms:1, execution_started:true,
    pass:false, status:'failed', source:{files:[],digest:hash('[]')}, results:[], steps, raw_artifacts,
    parser_inputs:writer.meta, input_generation:{...owner.reference,result_file:{device:String(st.dev),inode:String(st.ino)}}};
  report.result_record = verificationOutcomeRecord(report);
  const bytes = JSON.stringify(report), digest = hash(bytes);
  bindRunOutcome(owner.fd,owner.reference,digest);
  writeFileSync(fd,bytes);
  closeSync(fd);
  closeSync(owner.fd);
  return {report, path, digest, streams:steps[1].captured_streams, other:steps[0].captured_streams.stdout,
    change:(action,member,owner,condition) => changeNativeSource(action+'-native-source',path,digest,member.path,member.digest,owner,condition),
    close:() => retirePublishedParserInputs(path,digest,{closedDiagnosis:digest}),
    reopen:() => retirePublishedParserInputs(path,digest)};
}

test('failed command sources survive diagnosis and release independently per receiving owner', {skip:process.platform !== 'darwin'}, t => {
  const {report,streams,other,change,close,reopen} = failedCapture(t);
  const member = streams.stdout;
  const claim = acquireRunGeneration(report.input_generation);
  assert.equal(change('retain',member,'Finding A','review closes').status,'held');
  closeSync(claim.fd);
  for (const owner of ['Finding A','Finding B']) assert.equal(change('retain',member,owner,'review closes').status,'retained');
  const fallbackCondition = 'all references to this failed command source have been resolved or transferred';
  change('release',member,'failed-command-diagnosis',fallbackCondition);
  const result = close();
  assert.equal(result.status,'retired');
  assert.equal(readFileSync(other.path).length,0);
  assert.equal(result.native_streams.retained.length,3);
  const fallback = result.native_streams.retained.find(row => row.source_reference === streams.stderr.path);
  assert.equal(fallback.owner,'failed-command-diagnosis');
  assert.equal(change('retain',member,'Finding A','review closes').status,'retained');
  assert.throws(() => change('release',member,'Finding A','different condition'),/condition differs/);
  change('release',member,'Finding A','review closes');
  assert.equal(reopen().native_streams.retained.length,2);
  assert.equal(readFileSync(member.path,'utf8'),'command-stdout');
  change('release',member,'Finding B','review closes');
  assert.equal(readFileSync(member.path).length,0);
  assert.equal(readFileSync(streams.stderr.path,'utf8'),'command-stderr');
  change('release',streams.stderr,fallback.owner,fallback.release_condition);
  assert.equal(reopen().native_streams.retained.length,0);
  assert.throws(() => change('retain',member,'late Finding','late condition'),/after disposal/);
  assert.equal(change('release',member,'Finding B','review closes').status,'released');
  writeFileSync(member.path,'command-stdout');
  assert.throws(reopen,/new bytes/);
  assert.throws(() => change('release',member,'Finding B','review closes'),/new bytes/);
  assert.equal(readFileSync(member.path,'utf8'),'command-stdout');
});

test('damaged native dispositions and restored legacy sources refuse destructive reopening', {skip:process.platform !== 'darwin'}, t => {
  const failed = failedCapture(t);
  failed.change('retain',failed.streams.stdout,'review','review closes');
  const fd = openSync(failed.report.input_generation.path,'r+');
  writeSync(fd,Buffer.from('!'),0,1,fstatSync(fd).size-1);
  closeSync(fd);
  assert.throws(failed.close,/disposition digest/);
  assert.equal(readFileSync(failed.other.path,'utf8'),'compiler-stdout');
  const legacy = failedCapture(t,0);
  assert.equal(legacy.close().native_streams.retained.length,0);
  writeFileSync(legacy.streams.stdout.path,'command-stdout');
  assert.throws(() => legacy.change('retain',legacy.streams.stdout,'review','review closes'),/after disposal/);
  assert.throws(legacy.reopen,/new bytes/);
  assert.equal(readFileSync(legacy.streams.stdout.path,'utf8'),'command-stdout');
});

test('ordinary reopening finishes an interrupted final source release', {skip:process.platform !== 'darwin'}, t => {
  const run = failedCapture(t), member = run.streams.stdout;
  run.change('retain',member,'review','resolved');
  run.change('release',member,'failed-command-diagnosis','all references to this failed command source have been resolved or transferred');
  run.close();
  const child = `
    import fs from 'node:fs';
    import {syncBuiltinESMExports} from 'node:module';
    const [module, report, digest, stream, hash] = process.argv.slice(1);
    const inode = fs.statSync(stream,{bigint:true}).ino;
    const truncate = fs.ftruncateSync;
    fs.ftruncateSync = (fd, length) => {
      if (fs.fstatSync(fd,{bigint:true}).ino === inode) process.kill(process.pid,'SIGKILL');
      truncate(fd, length);
    };
    syncBuiltinESMExports();
    const {changeNativeSource} = await import(module);
    changeNativeSource('release-native-source',report,digest,stream,hash,'review','resolved');
  `;
  const result = spawnSync(process.execPath,['--input-type=module','-e',child,new URL('./retention.mjs',import.meta.url).href,
    run.path,run.digest,member.path,member.digest]);
  assert.equal(result.signal,'SIGKILL',result.stderr.toString());
  assert.equal(readFileSync(member.path,'utf8'),'command-stdout');
  assert.equal(run.reopen().status,'retired');
  assert.equal(readFileSync(member.path).length,0);
  assert.equal(readFileSync(run.streams.stderr.path,'utf8'),'command-stderr');
  assert.equal(run.change('release',member,'review','resolved').status,'released');
});

test('an unregistered failure citation survives a declared owner and interrupted legacy cleanup', {skip:process.platform !== 'darwin'}, t => {
  for (const phase of ['open','sealed']) {
    const run = failedCapture(t), member = run.streams.stdout;
    if (phase === 'sealed') {
      // A legacy interrupted closer sealed its original control and consumed
      // just the other member. No durable receiving claim existed at that cut.
      sealRunGeneration(run.report.input_generation);
      writeFileSync(run.streams.stderr.path,'');
    } else {
      run.change('retain',member,'registered Finding','resolved');
    }
    const close = run.close();
    const fallback = close.native_streams.retained.find(row => row.source_reference === member.path && row.owner === 'failed-command-diagnosis');
    assert(fallback);
    if (phase === 'open') run.change('release',member,'registered Finding','resolved');
    else assert.equal(close.native_streams.retained.some(row => row.source_reference === run.streams.stderr.path),false);
    assert.equal(readFileSync(run.other.path).length,0);
    assert.equal(run.reopen().status,'retired');
    assert.equal(readFileSync(member.path,'utf8'),'command-stdout');
    run.change('release',member,fallback.owner,fallback.release_condition);
    assert.equal(readFileSync(member.path).length,0);
  }
});

test('the inherited last reader retains an open generation after its coordinator exits', {skip: process.platform !== 'darwin', timeout: 15000}, async () => {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'run-generation-')));
  const path = join(directory, 'control');
  const raw = join(directory, 'sample');
  writeFileSync(raw, 'bytes still in use');
  const owner = createRunGeneration(path);
  const reader = acquireRunGeneration(owner.reference);
  assert.equal(reader.status, 'acquired');
  // The managed reader's child inherits only its read-only control FD. The
  // coordinator exits before the second read, leaving the descendant live.
  const descendant = `
    const fs = require('node:fs');
    console.log(fs.readFileSync(process.argv[1], 'utf8'));
    process.stdin.once('data', () => {
      console.log(fs.readFileSync(process.argv[1], 'utf8'));
      fs.closeSync(3);
      process.exit(0);
    });
  `;
  const coordinator = `
    const child = require('node:child_process').spawn(process.execPath,
      ['-e', process.argv[1], process.argv[2]], {stdio: [4,1,2,3]});
    child.unref();
  `;
  const child = spawn(process.execPath, ['-e', coordinator, descendant, raw], {stdio: ['ignore', 'pipe', 'inherit', reader.fd, 'pipe']});
  const exited = once(child, 'exit');
  const closed = once(child, 'close');
  const lines = createInterface({input: child.stdout})[Symbol.asyncIterator]();
  try {
    closeSync(reader.fd);
    closeSync(owner.fd);
    assert.deepEqual(await exited, [0, null]);
    assert.equal((await lines.next()).value, 'bytes still in use');
    assert.deepEqual(sealRunGeneration(owner.reference), {status: 'busy'});
    const late = acquireRunGeneration(owner.reference);
    assert.equal(late.status, 'acquired');
    closeSync(late.fd);
    child.stdio[4].end('finish');
    assert.equal((await lines.next()).value, 'bytes still in use');
    await closed;
    assert.deepEqual(sealRunGeneration(owner.reference), {status: 'sealed'});
    assert.deepEqual(acquireRunGeneration(owner.reference), {status: 'sealed', retired: false});
    assert.deepEqual(sealRunGeneration(owner.reference), {status: 'sealed'});
  } finally {
    child.stdio[4].destroy();
  }
});

test('replacing a control preserves the foreign bytes and the original generation', {skip: process.platform !== 'darwin'}, () => {
  const directory = realpathSync(mkdtempSync(join(tmpdir(), 'run-generation-drift-')));
  const path = join(directory, 'control');
  const owner = createRunGeneration(path);
  closeSync(owner.fd);
  renameSync(path, join(directory, 'original'));
  writeFileSync(path, 'unrelated private content', {mode: 0o600});
  assert.throws(() => sealRunGeneration(owner.reference), /identity changed/);
  assert.equal(readFileSync(path, 'utf8'), 'unrelated private content');
  assert.equal(readFileSync(join(directory, 'original'), 'utf8').at(-1), 'O');
});

test('native nextest build metadata is the exact final line of a successful Cargo stream',()=>{
  const artifact={reason:'compiler-artifact',fresh:false,package_id:'test',filenames:[]};
  const finished={reason:'build-finished',success:true};
  const input=Buffer.from(' { "rust-build-meta": {}, "rust-binaries": {} }\n');
  const framed=rows=>Buffer.concat([Buffer.from(rows.map(row=>JSON.stringify(row)+'\n').join('')),input]);
  const native=framed([artifact,finished]);
  const decoded=nextestBuildMessages(native);
  assert.equal(decoded.artifacts,1);
  assert.deepEqual(decoded.input,input);
  assert.equal(decoded.summary.offset+decoded.summary.bytes,native.length);
  assert.throws(()=>nextestBuildMessages(framed([artifact])),/Unbound/);
  assert.throws(()=>nextestBuildMessages(framed([{...finished,success:false}])),/did not finish/);
  assert.throws(()=>nextestBuildMessages(Buffer.concat([native,input])),/trailing/);
});

test('Cargo observation requires a fresh physical emission under this producer target',async t=>{
  const target=realpathSync(mkdtempSync(join(tmpdir(),'native-cargo-observation-')));
  const st=lstatSync(target,{bigint:true});
  const generation={target,retirement_version:1,id:'fixture',owner:{id:'reader'},
    directory:{device:String(st.dev),inode:String(st.ino)}};
  const request={cargo_output_generation:generation};
  const old=join(target,'unrelated'),fresh=join(target,'emitted'),unreported=join(target,'not-announced');
  t.after(()=>{for(const path of [old,fresh,unreported])unlinkSync(path);rmdirSync(target);});
  writeFileSync(old,'foreign original');
  const receiver=cargoOutputReceiver(request,target);
  assert.throws(()=>cargoOutputReceiver(request,tmpdir()),/selected producer target/);
  await new Promise(done=>setTimeout(done,5));
  writeFileSync(fresh,'new native result');
  writeFileSync(unreported,'other producer');
  const row={reason:'compiler-artifact',package_id:'p',manifest_path:'/project/Cargo.toml',
    target:{src_path:'/project/src/lib.rs',kind:['lib']},fresh:false,filenames:[old,fresh]};
  const completed={reason:'build-finished',success:true};
  for(const item of [row,completed])receiver.push(Buffer.from(JSON.stringify(item)+'\n'));
  const observation=receiver.finish(true);
  assert.equal(observation.complete,true);
  assert.deepEqual(observation.members.map(member=>member.path),[fresh]);
  const failed=cargoOutputReceiver(request,target);
  failed.push(Buffer.from(JSON.stringify({...completed,success:false})+'\n'));
  assert.equal(failed.finish(true).complete,false);
  assert.equal(readFileSync(old,'utf8'),'foreign original');
  assert.equal(readFileSync(unreported,'utf8'),'other producer');
});

test('standalone compiler export needs both rustc declaration and matching selected bytes',async t=>{
  const root=realpathSync(mkdtempSync(join(tmpdir(),'standalone-dep-info-')));
  const hostDir=join(root,'aarch64-apple-darwin'),releaseDir=join(hostDir,'release');
  const depDir=join(releaseDir,'deps'),exported=join(releaseDir,'keelume');
  const stat=lstatSync(root,{bigint:true}),directory={device:String(stat.dev),inode:String(stat.ino)};
  mkdirSync(depDir,{recursive:true});
  const paths=[];
  t.after(()=>{for(const path of paths)unlinkSync(path);rmdirSync(depDir);rmdirSync(releaseDir);rmdirSync(hostDir);rmdirSync(root);});
  const generation={target:root,directory,retirement_version:1,id:'build',owner:{id:'reader'},
    export:{target:root,directory,selected:exported}};
  const info=path=>{paths.push(path);return path;};
  const source='crates/keelume-cli/src/main.rs';
  const request={cwd:'/project',program:'cargo',args:['build'],cargo_output_generation:generation};
  const receiver=cargoOutputReceiver(request,root);
  const mismatchedBytes=cargoOutputReceiver(request,root);
  await new Promise(done=>setTimeout(done,5));
  writeFileSync(info(exported),'exact selected bytes');
  const native=info(join(depDir,'keelume-0123456789abcdef'));
  const remnant=info(join(depDir,'keelume-0123456789abcdee'));
  for(const [binary,src] of [[native,source],[remnant,'unrelated.rs']]){
    writeFileSync(binary,'exact selected bytes');
    writeFileSync(info(binary+'.d'),binary+'.d: '+src+'\n\n'+binary+': '+src+'\n');
  }
  const record={reason:'compiler-artifact',package_id:'p',fresh:false,profile:{test:false},
    manifest_path:'/project/crates/keelume-cli/Cargo.toml',target:{name:'keelume',kind:['bin'],src_path:'/project/'+source},
    executable:exported,filenames:[exported]};
  const announcement=Buffer.from(JSON.stringify(record)+'\n{"reason":"build-finished","success":true}\n');
  receiver.push(announcement);
  const capture=receiver.finish(true);
  assert.deepEqual(capture.members.map(m=>m.path).sort(),[exported,native,native+'.d'].sort());
  writeFileSync(native,'different compiler bytes');
  mismatchedBytes.push(announcement);
  assert.deepEqual(mismatchedBytes.finish(true).members.map(m=>m.path),[exported]);
  const nativeTest=cargoOutputReceiver({...request,args:['test','--','--exact']},root);
  nativeTest.push(Buffer.from('{"reason":"build-finished","success":true}\nFAILED selected Rust test\n'));
  assert.equal(nativeTest.finish(false,true).complete,true);
  assert.equal(nativeTest.finish(false,false).complete,false);
});
