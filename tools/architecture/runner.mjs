import {spawn,spawnSync} from 'node:child_process';
import {createHash, randomUUID} from 'node:crypto';
import {existsSync, readFileSync, writeFileSync, mkdirSync, mkdtempSync, readdirSync, statSync, unlinkSync, realpathSync, openSync, closeSync, lstatSync, linkSync, fstatSync, fsyncSync, writeSync, constants} from 'node:fs';
import {resolve, join, relative, dirname, basename, isAbsolute, sep} from 'node:path';
import {fileURLToPath} from 'node:url';
import {beginArchitectureFacts,directoryIdentity,retireArchitectureFacts,cargoOutputReceiver,retireCargoOutputs,observeInterruptedBuildTransfer,withBuildGeneration,capturedStreamIdentity,observeClosedStream,withNativeSourceObservation,readCapturedStream,acquireRunGeneration,appendParserInput,observeParserInputs,retirePublishedParserInputs,observeRunPublication} from './retention.mjs';
import {parseNameStatus,verificationDigest,verifyExecutionResults,verificationOutcomeRecord} from './verification.mjs';

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '../..');
export const PIN = {release:'1.97.1',commit:'8bab26f4f68e0e26f0bb7960be334d5b520ea452',host:'aarch64-apple-darwin'};
export const hash = value => createHash('sha256').update(value).digest('hex');
export const fileHash = path => hash(readFileSync(path));
export const json = path => JSON.parse(readFileSync(path, 'utf8'));
export function save(path,value) {
  const descriptor=openSync(path,constants.O_WRONLY|constants.O_CREAT|constants.O_TRUNC|constants.O_NOFOLLOW,0o600);
  try {writeFileSync(descriptor,JSON.stringify(value,null,2)+'\n');} finally {closeSync(descriptor);}
}
export const demand = (condition, message) => {if (!condition) throw Error(`architecture incomplete: ${message}`);};

// A known native rejection is complete and may satisfy a negative control.
// Diagnostic delivery is separate from native/raw capture completeness.
export const commandCompleted=result=>Number.isInteger(result?.status)&&result.signal==null&&
  !result.error&&result.capture_complete!==false&&!result.raw_read_error&&
  (result.capture_shell==null||result.capture_shell.status===0&&
    result.capture_shell.signal==null&&!result.capture_shell.error);

// The synchronous coordinator retains its existing call graph. Logged work
// uses this same module's private capture shell so native bytes become visible
// while it is running. Unlogged read-only Git probes keep spawnSync.
export function execute(program,args,{cwd=ROOT,env={},log,allowFailure=false,raw=false,input,context=null,echoStdout=true,inputClaimFd=null,cargoOutputGeneration=null,cargoDebugTargets=null}={}) {
  const started=performance.now(),environment={...process.env,...env};
  if(env.RUSTC_BOOTSTRAP===undefined)delete environment.RUSTC_BOOTSTRAP;
  for(const [key,value] of Object.entries(environment))if(value===null)delete environment[key];
  let result;
  if(log) {
    const bytes=input==null?Buffer.alloc(0):Buffer.isBuffer(input)?input:Buffer.from(input);
    const request={program,args,cwd,log,context,echo_stdout:echoStdout,input_bytes:bytes.length};
    if(inputClaimFd!==null)request.inherited_input_claim=true;
    if(cargoOutputGeneration?.retirement_version===1){
      request.cargo_output_generation=cargoOutputGeneration;
      if(cargoDebugTargets?.length){
        request.cargo_debug_targets=cargoDebugTargets;
        request.cargo_debug_compiler='rustc version '+PIN.release+' ('+PIN.commit.slice(0,9)+' ';
      }
    }
    save(log+'.json',{...request,input_bytes:bytes.length,status:null,signal:null,
      state:'running',capture_complete:false,started_at_ms:Date.now()});
    const capture=spawnSync(process.execPath,[fileURLToPath(import.meta.url),'--capture-child'],{
      cwd,env:environment,input:Buffer.concat([Buffer.from(JSON.stringify(request)+'\n'),bytes]),
      stdio:inputClaimFd===null?['pipe','pipe','inherit']:['pipe','pipe','inherit',inputClaimFd],maxBuffer:1024*1024});
    try {
      result=JSON.parse(capture.stdout.toString('utf8'));
      if(result.cargo_outputs_digest){
        const saved=JSON.parse(readFileSync(log+'.json'));
        demand(saved.state==='captured'&&hash(JSON.stringify(saved.cargo_outputs))===result.cargo_outputs_digest,'Cargo capture handoff differs');
        result.cargo_outputs=saved.cargo_outputs;
      }
      demand(result&&typeof result==='object'&&typeof result.capture_complete==='boolean'&&
        (result.status===null||Number.isInteger(result.status)), 'capture shell returned no terminal record');
    } catch(error) {result={status:null,signal:null,error:String(error),capture_complete:false};}
    result.capture_shell={status:capture.status,signal:capture.signal,error:capture.error?.message??null};
    if(capture.status!==0||capture.signal!=null||capture.error) {
      result.error??='capture shell did not complete: '+(capture.error?.message??capture.signal??capture.status);
      result.capture_complete=false;
    }
    if(!result.capture_complete)result.error??='native streams did not close completely';
    try {
      const captured={};
      const bytesFor=role=>{
        if(!result.stream_identities)return readFileSync(log+'.'+role);
        const {bytes,member}=readCapturedStream(log+'.'+role,result.stream_identities[role]);
        captured[role]=member;
        return bytes;
      };
      const stdout=bytesFor('stdout'),stderr=bytesFor('stderr');
      if(result.stream_identities)result.captured_streams=captured;
      result.stdout=raw?stdout:stdout.toString('utf8');result.stderr=raw?stderr:stderr.toString('utf8');
    } catch(error) {
      result.raw_read_error=String(error);result.error??=result.raw_read_error;result.capture_complete=false;
    }
  } else result=spawnSync(program,args,{cwd,env:environment,encoding:raw?null:'utf8',input,
    stdio:inputClaimFd===null?'pipe':['pipe','pipe','pipe',inputClaimFd],maxBuffer:32*1024*1024});
  const record={program,args,cwd,context,echo_stdout:echoStdout,pid:result.pid??null,status:result.status,signal:result.signal,
    error:typeof result.error==='string'?result.error:result.error?.message,
    capture_complete:result.capture_complete??!result.error,
    diagnostic_complete:result.diagnostic_complete??null,diagnostic_error:result.diagnostic_error??null,
    capture_shell:result.capture_shell??null,raw_read_error:result.raw_read_error??null,state:'finished',
    ...(result.captured_streams?{captured_streams:result.captured_streams}:{}),
    ...(result.cargo_outputs?{cargo_outputs:result.cargo_outputs}:{}),
    started_at_ms:result.started_at_ms??null,finished_at_ms:Date.now(),
    elapsed_ms:performance.now()-started,maximum_rss_bytes:null,
    memory_note:'child peak RSS is not measured by this subprocess runner; an external time -l measurement may supplement it'};
  if(log)save(log+'.json',record);
  if(!allowFailure)demand(record.status===0&&commandCompleted(record),
    `${program} exited ${result.status}: ${record.error||result.stderr?.slice(-3500)}`);
  return {...record,stdout:result.stdout??(raw?Buffer.alloc(0):''),stderr:result.stderr??(raw?Buffer.alloc(0):'')};
}

async function captureChild() {
  const chunks=[];for await(const chunk of process.stdin)chunks.push(chunk);
  const bytes=Buffer.concat(chunks),newline=bytes.indexOf(10);
  demand(newline>=0,'capture request missing header');
  const request=JSON.parse(bytes.subarray(0,newline).toString('utf8')),input=bytes.subarray(newline+1);
  demand(input.length===request.input_bytes&&isAbsolute(request.log),'capture input/path mismatch');
  const stdout=openSync(request.log+'.stdout',constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
  let stderr;
  try {stderr=openSync(request.log+'.stderr',constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);}
  catch(error){closeSync(stdout);throw error;}
  const started_at_ms=Date.now();let error=null,diagnostic_error=null,diagnosticTail=Promise.resolve();
  process.stderr.on('error',problem=>{diagnostic_error??=String(problem);});
  // Both the shell and the native input reader retain the same read-only open description.
  const cargo=cargoOutputReceiver(request);
  // An input-free native invocation receives EOF. Creating a pipe and
  // writing an empty chunk can race short-lived version/read-only commands.
  const stdin=input.length?'pipe':'ignore';
  const child=spawn(request.program,request.args,{cwd:request.cwd,env:process.env,
    stdio:request.inherited_input_claim?[stdin,'pipe','pipe',3]:[stdin,'pipe','pipe']});
  const writeAll=(descriptor,chunk)=>{let offset=0;while(offset<chunk.length){
    const written=writeSync(descriptor,chunk,offset,chunk.length-offset);demand(written>0,'capture write made no progress');offset+=written;}};
  save(request.log+'.json',{...request,pid:child.pid??null,state:'running',status:null,signal:null,
    capture_complete:false,started_at_ms});
  const retain=(stream,descriptor,chunk,echo)=>{
    try {writeAll(descriptor,chunk);}catch(problem){error??=String(problem);}
    if(!echo||diagnostic_error!==null)return;
    // Pace both native streams through the ordinary Writable callback. This
    // retains at most one paused chunk per source, rather than sync-writing a
    // nonblocking diagnostic fd or buffering an unbounded duplicate stream.
    stream.pause();
    diagnosticTail=diagnosticTail.then(()=>new Promise(done=>{
      if(diagnostic_error!==null){done();return;}
      try {process.stderr.write(chunk,problem=>{if(problem)diagnostic_error??=String(problem);done();});}
      catch(problem){diagnostic_error??=String(problem);done();}
    })).finally(()=>stream.resume());
  };
  // Diagnostic failure is reported separately; it does not change native
  // termination or make already complete raw bytes incomplete.
  child.stdout.on('data',chunk=>{cargo?.push(chunk);retain(child.stdout,stdout,chunk,request.echo_stdout!==false);});
  child.stderr.on('data',chunk=>retain(child.stderr,stderr,chunk,true));
  child.stdout.on('error',problem=>{error??=String(problem);});
  child.stderr.on('error',problem=>{error??=String(problem);});
  child.stdin?.on('error',problem=>{error??=String(problem);});
  child.on('error',problem=>{error??=String(problem);});
  child.stdin?.end(input);
  const termination=await new Promise(resolve=>child.on('close',(status,signal)=>resolve({status,signal})));
  await diagnosticTail;
  let stream_identities;
  if(request.inherited_input_claim&&request.context?.run&&dirname(request.log)===dirname(request.context.run)) {
    try {stream_identities={stdout:capturedStreamIdentity(stdout),stderr:capturedStreamIdentity(stderr)};}
    catch(problem){error??=String(problem);}
  }
  try {closeSync(stdout);closeSync(stderr);}catch(problem){error??=String(problem);}
  let cargo_outputs_digest;
  if(cargo){
    const cargo_outputs=cargo.finish(termination.status===0&&error===null,Number.isInteger(termination.status)&&error===null);
    save(request.log+'.json',{...request,...termination,pid:child.pid??null,state:'captured',started_at_ms,cargo_outputs});
    cargo_outputs_digest=hash(JSON.stringify(cargo_outputs));
  }
  process.stdout.write(JSON.stringify({...termination,pid:child.pid??null,error,started_at_ms,stream_identities,cargo_outputs_digest,
    capture_complete:error===null,diagnostic_complete:diagnostic_error===null,diagnostic_error}));
}

// One finite consumer of the portable parser. Raw nextest chunks never make a
// UTF-8 round trip in Node; only the parser's normalized JSON is decoded here.
export function invokeNextestParser(parser,operation,fields={},chunks=[],{log,context=null,inputClaimFd=null,parserInputs=null}={}) {
  if(parser?.build_generation) {
    return withBuildGeneration(parser.build_generation,join(parser.output_root,'installed-product-'+parser.compiler.digest),
      () => invokeParserWithAvailableInput(parser,operation,fields,chunks,{log,context,inputClaimFd,parserInputs}));
  }
  return invokeParserWithAvailableInput(parser,operation,fields,chunks,{log,context,inputClaimFd,parserInputs});
}

function invokeParserWithAvailableInput(parser,operation,fields,chunks,{log,context,inputClaimFd,parserInputs}) {
  demand(isAbsolute(parser?.binary??'')&&fileHash(parser.binary)===parser.binary_digest,
    'shared nextest parser binary missing/drifted');
  demand(['inventory','run_plan','results'].includes(operation)&&chunks.every(row=>Buffer.isBuffer(row.bytes)),
    'shared parser requires an operation and original raw bytes');
  const header={...fields,schema_version:1,kind:'nextest_parser_request',operation,
    chunks:chunks.map(row=>({role:row.role,byte_length:row.bytes.length,digest:'sha256:'+hash(row.bytes)}))};
  const input=Buffer.concat([Buffer.from(JSON.stringify(header)+'\n'),...chunks.map(row=>row.bytes)]);
  const frame=parserInputs?appendParserInput(parserInputs,log,input):null;
  if(log&&!frame)writeFileSync(log+'.request',input,{flag:'wx',mode:0o600});
  const result=execute(parser.binary,['parse-nextest'],{input,raw:true,log,context,inputClaimFd,echoStdout:false,allowFailure:true});
  if(frame) {
    frame.native_complete=commandCompleted(result);
    if(result.captured_streams)frame.captured_streams=result.captured_streams;
  }
  demand(fileHash(parser.binary)===parser.binary_digest,'shared nextest parser changed during execution');
  demand(result.status===0&&commandCompleted(result),
    'shared nextest parser refused '+operation+': '+result.stderr.toString('utf8'));
  const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(result.stdout));
  demand(value.schema_version===1&&value.kind==='nextest_parser_response'&&value.operation===operation,
    'unexpected shared nextest parser response');
  return value;
}

export const referenceParserFiles=['Cargo.toml','Cargo.lock','src/lib.rs','src/main.rs','tests/contract.rs']
  .map(path=>'tools/reference-evidence/rust/'+path);
export function referenceParserInputs() {
  return referenceParserFiles.map(path=>({path,digest:fileHash(join(ROOT,path))}));
}

// A receipt consumer binds the exact bytes it parses. Never reopen the path
// between verifying the supplied digest and decoding its original.
export function readBoundBuildReceipt(path,digest,label) {
  demand(isAbsolute(path??'')&&/^[a-f0-9]{64}$/.test(digest??''),label);
  const fd=openSync(path,constants.O_RDONLY|constants.O_NONBLOCK);
  try {
    const before=fstatSync(fd,{bigint:true});
    demand(before.isFile(),label);
    const bytes=readFileSync(fd),after=statSync(path,{bigint:true});
    demand(before.dev===after.dev&&before.ino===after.ino&&before.ctimeNs===after.ctimeNs&&
      before.size===after.size&&BigInt(bytes.length)===before.size&&hash(bytes)===digest,label);
    return JSON.parse(bytes);
  } finally {closeSync(fd);}
}

// The producer's fresh run directory owns this receipt. Re-entry cannot replace
// an earlier pair. Return the digest of the exact bytes supplied to the writer.
export function publishBuildReceipt(path,receipt) {
  const bytes=Buffer.from(JSON.stringify(receipt,null,2)+'\n');
  const fd=openSync(path,constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW|constants.O_WRONLY,0o600);
  try {writeFileSync(fd,bytes);fsyncSync(fd);} finally {closeSync(fd);}
  const parent=openSync(dirname(path),constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
  try {fsyncSync(parent);} finally {closeSync(parent);}
  return hash(bytes);
}

export function readReferenceParserReceipt(path,digest) {
  const receipt=readBoundBuildReceipt(path,digest,'shared parser receipt missing/drifted');
  if(receipt.schema_version===2) {
    demand(isAbsolute(receipt.output_root)&&/^[a-f0-9]{64}$/.test(receipt.compiler.digest)&&
      receipt.target===join(receipt.build_generation.target,'reference-parser'),'shared parser generation path differs');
    return withBuildGeneration(receipt.build_generation,join(receipt.output_root,'installed-product-'+receipt.compiler.digest),
      ()=>verifyReferenceParserReceipt(receipt));
  }
  return verifyReferenceParserReceipt(receipt);
}

function verifyReferenceParserReceipt(receipt) {
  const inputs=referenceParserInputs(),source=sourceIdentity();
  demand([1,2].includes(receipt.schema_version)&&receipt.kind==='reference-parser-build'&&receipt.source_root===ROOT&&
    JSON.stringify(receipt.inputs)===JSON.stringify(inputs)&&
    receipt.lock_digest===inputs.find(row=>row.path.endsWith('/Cargo.lock')).digest&&
    receipt.source.commit===source.commit&&receipt.source.digest===source.digest,
    'shared parser source/lock differs');
  const {compiler,environment,artifact,build}=receipt;
  demand(['release','commit','host'].every(key=>compiler[key]===PIN[key])&&
    fileHash(compiler.path)===compiler.digest,'shared parser compiler differs');
  demand(isAbsolute(receipt.target)&&realpathSync(receipt.target)===receipt.target&&
    assertRunnerBuildPath(receipt.target),'shared parser target differs');
  const manifest=join(ROOT,'tools/reference-evidence/rust/Cargo.toml');
  demand(environment.CARGO_TARGET_DIR===receipt.target&&environment.CARGO_BUILD_BUILD_DIR===receipt.target&&
    environment.RUSTC===compiler.path&&environment.CARGO_BUILD_RUSTC===null&&environment.RUSTC_BOOTSTRAP===null&&
    environment.RUSTC_WRAPPER===''&&environment.RUSTC_WORKSPACE_WRAPPER==='',
    'shared parser compiler environment differs');
  const args=['+'+PIN.release,'build','--manifest-path',manifest,'--offline','--locked','--release',
    '--bin','keelume-reference-evidence','--target',PIN.host,'--message-format=json'];
  demand(build.program==='cargo'&&build.cwd===ROOT&&JSON.stringify(build.args)===JSON.stringify(args)&&
    build.status===0&&commandCompleted(build),'shared parser build command differs');
  demand(receipt.package.name==='keelume-reference-evidence'&&receipt.package.manifest_path===manifest&&
    artifact.package_id===receipt.package.id&&artifact.manifest_path===manifest&&
    artifact.target.name==='keelume-reference-evidence'&&JSON.stringify(artifact.target.kind)==='["bin"]'&&
    artifact.target.src_path===join(ROOT,'tools/reference-evidence/rust/src/main.rs')&&
    artifact.profile.test===false&&artifact.profile.debug_assertions===false&&artifact.profile.opt_level==='3'&&
    receipt.binary===join(receipt.target,PIN.host,'release/keelume-reference-evidence')&&
    artifact.executable===receipt.binary&&realpathSync(receipt.binary)===receipt.binary&&
    fileHash(receipt.binary)===receipt.binary_digest,'shared parser artifact/binary differs');
  return receipt;
}

export function sourceIdentity(root=ROOT) {
  const names = execute('git',['ls-files','--cached','--others','--exclude-standard','-z'],{cwd:root}).stdout.split('\0').filter(Boolean).sort();
  // Documentation is included too: the product currently embeds the skill.
  const files = names.map(name=>[name,existsSync(join(root,name))?fileHash(join(root,name)):'deleted']);
  return {commit:execute('git',['rev-parse','HEAD'],{cwd:root}).stdout.trim(),digest:hash(JSON.stringify(files)),files};
}

export function verificationChanges(base,root=ROOT) {
  demand(/^[a-f0-9]{40}$/.test(base),'verification requires a fixed full base commit');
  demand(execute('git',['rev-parse','--verify',base+'^{commit}'],{cwd:root}).stdout.trim()===base,
    'verification base does not identify that exact commit');
  const head=execute('git',['rev-parse','HEAD'],{cwd:root}).stdout.trim(),diffs=[];
  for(const args of [
    ['diff','--name-status','-z','--find-renames',base,head,'--'],
    ['diff','--cached','--name-status','-z','--find-renames',head,'--'],
    ['diff','--name-status','-z','--find-renames','--'],
  ]) {
    const result=execute('git',args,{cwd:root});
    diffs.push({args,raw:result.stdout,changes:parseNameStatus(result.stdout)});
  }
  const untracked=execute('git',['ls-files','--others','--exclude-standard','-z'],{cwd:root}).stdout;
  demand(untracked===''||untracked.endsWith('\0'),'truncated untracked path list');
  const changes=[...diffs.flatMap(row=>row.changes),
    ...untracked.split('\0').filter(Boolean).map(path=>({status:'A',paths:[path]}))];
  return {base,head,changes,diffs,untracked,diff_digest:hash(JSON.stringify({diffs,untracked}))};
}

export function verificationInputs(base,root=ROOT) {
  const {head,...facts}=verificationChanges(base,root),source=sourceIdentity(root);
  demand(source.commit===head,'HEAD changed during verification input acquisition');
  return {...facts,source};
}

// History reads the tool's fixed result separately from today's raw presence.
// Missing raw never creates a fresh PASS or releases same-basis repeat admission.
export function observeVerificationReports(runs,explicit=null,{inspectRaw=true,advanceRetirement=false}={}) {
  const paths=existsSync(runs)?readdirSync(runs,{withFileTypes:true})
    .filter(row=>row.isDirectory()).map(row=>join(runs,row.name,'verification.json')):[];
  if(explicit)paths.push(resolve(explicit));
  return [...new Set(paths)].filter(path=>existsSync(path)||path===explicit).map(path=>{
    let report,digest,bytes;
    try {
      const raw=readFileSync(path);bytes=raw.length;report=JSON.parse(raw);digest=hash(raw);
      const raw_availability=observeVerificationRaw(report,{inspect:inspectRaw,path,digest});
      demand(report.result_record&&JSON.stringify(report.result_record)===JSON.stringify(verificationOutcomeRecord(report)),
        'historical result missing, unsupported or changed');
      const publication_bound=observeRunPublication(path,report,digest)===true;
      let parser_input_retirement,cargo_output_retirement,architecture_fact_retirement;
      if(advanceRetirement&&report.parser_inputs&&dirname(dirname(path))===runs&&
          report.input_generation?.path===join(dirname(path),'retention.control')) {
        try {
          const current=observeParserInputs(report.parser_inputs,report.input_generation);
          parser_input_retirement=current.status==='retired'&&!current.native_dispositions?current:retirePublishedParserInputs(path,digest);
          } catch(error) {
          parser_input_retirement={status:'held',reason:String(error),next:'reopen the original generation'};
        }
        if(report.architecture_verdict)architecture_fact_retirement=retireArchitectureFacts(path,digest);
        if(report.build_generation?.retirement_version===1){
          try {cargo_output_retirement=retireCargoOutputs(path,digest);}
          catch(error){cargo_output_retirement={status:'held',reason:String(error),next:'reopen the original Cargo generation'};}
        }
      }
      const build_transfer=report.status==='failed'&&!report.build_generation&&dirname(dirname(path))===runs
        ?observeInterruptedBuildTransfer(path,report):undefined;
      return {path,digest,bytes,report,result_status:report.result_record.status,result_confirmed:true,publication_bound,
        ...(build_transfer?{build_transfer}:{}),...(architecture_fact_retirement?{architecture_fact_retirement}:{}),...(cargo_output_retirement?{cargo_output_retirement}:{}),
        verified:report.basis!=null,raw_availability,...(parser_input_retirement?{parser_input_retirement}:{}),
        ...(report.basis?{}:{reason:'confirmed result has no comparable complete basis'})};
    } catch(error) {
      // Explicit reports outside this run root only supply history; their
      // siblings are not local producer recovery inputs.
      const build_transfer=dirname(dirname(path))===runs?observeInterruptedBuildTransfer(path,report):undefined;
      return {path,digest,bytes,report,result_status:'unknown',result_confirmed:false,verified:false,
      ...(build_transfer?{build_transfer}:{}),
      raw_availability:report?observeVerificationRaw(report,{inspect:inspectRaw,path,digest}):{status:'unknown',reason:'report unavailable'},
      reason:String(error)};}
  });
}

// A create-only locator points at the first terminal refusal for the same result.
export function publishVerificationRework(path,report,digest) {
  const signal=report.repeat?.rework_signal;
  if(!signal||report.status!=='refused'||!digest||report.output.kind!=='project_private'||
      !observeRunPublication(path,report,digest))return null;
  if(!report.source.files.some(([name,digest])=>name==='.keelume/project.md'&&/^[a-f0-9]{64}$/.test(digest)))return null;
  const runs=dirname(dirname(path)),original=signal.original_result;
  if(dirname(dirname(original.path))!==runs||basename(original.path)!=='verification.json')return null;
  const hex=signal.signal_id.slice(7),locator=join(runs,'rework-'+hex+'.json');
  const source=join(dirname(path),'rework-locator.json');
  publishBuildReceipt(source,{schema_version:1,signal_id:signal.signal_id,repeat_run:basename(dirname(path)),repeat_digest:digest});
  try {
    try {linkSync(source,locator);} catch(error) {
      if(error.code!=='EEXIST')throw error;
      // The first refusal owns the historical link. Only advertise it if its original still binds.
      const descriptor=openSync(locator,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
      try {
        const stat=fstatSync(descriptor),pointer=JSON.parse(readFileSync(descriptor));
        demand(stat.isFile()&&(stat.mode&0o777)===0o600&&stat.uid===process.geteuid()&&
          pointer.schema_version===1&&pointer.signal_id===signal.signal_id&&/^run-[A-Za-z0-9]{6}$/.test(pointer.repeat_run),
          'existing rework locator differs');
        const previous=join(runs,pointer.repeat_run,'verification.json');
        const first=readBoundBuildReceipt(previous,pointer.repeat_digest,'the first repeat refusal changed');
        demand(first.status==='refused'&&first.repeat?.rework_signal?.signal_id===signal.signal_id&&
          observeRunPublication(previous,first,pointer.repeat_digest),'the original repeat refusal is unconfirmed');
      } finally {closeSync(descriptor);}
    }
    const directory=openSync(runs,constants.O_RDONLY|constants.O_DIRECTORY|constants.O_NOFOLLOW);
    try {fsyncSync(directory);} finally {closeSync(directory);}
  } finally {unlinkSync(source);}
  const work_path='.keelume/materials/work/rework/'+hex+'.md';
  return {signal_id:signal.signal_id,path:locator,work_path,
    entry:{group:'materials',action:'work-prepare'},
    request:{protocol:'keelume/1',schema_version:2,signal_id:signal.signal_id,candidate_commit:signal.candidate_commit},
    required_inputs:'Use the physical Project and implementation roots of this run for materials work-prepare.'};
}

export function observeVerificationRaw(report,{inspect=true,path,digest}={}) {
  if(!Array.isArray(report.raw_artifacts)||report.dependencies!=null&&!Array.isArray(report.dependencies))
    return {status:'unknown',reason:'raw inventory unavailable/malformed'};
  const rows=[...report.raw_artifacts,...(report.dependencies??[])];
  if(!inspect)return {status:'unknown',reason:'raw bytes not read for history/repeat comparison',references:rows.length};
  if(!Array.isArray(report.raw_artifacts))return {status:'unknown',reason:'raw inventory unavailable'};
  const captures=[...(report.steps??[]),...(report.parser_inputs?.frames??[])];
  const owned=new Map(captures.flatMap(capture=>Object.values(capture.captured_streams??{}).map(member=>[member.path,member])));
  function inspectRows(state,claims) {
    const observations=[...new Map(rows.map(row=>[row.path,row])).values()].map(row=>{
      try {
        demand(isAbsolute(row.path)&&/^[a-f0-9]{64}$/.test(row.digest),'malformed original reference');
        if(owned.has(row.path)) {
          const entries=claims?.forMember(row.path)??[];
          if(state==='R'||entries.some(item=>item.status==='retained'))
            return {path:row.path,...observeClosedStream(owned.get(row.path),entries)};
          if(state!=='O')return {path:row.path,status:'unknown'};
        }
        return {path:row.path,status:fileHash(row.path)===row.digest?'available':'drifted'};
      } catch(error){return {path:row.path,status:error.code==='ENOENT'?'missing':'unknown'};}
    });
    let parser_inputs;
    if(report.parser_inputs) {
      if (state) {
        try {parser_inputs=observeParserInputs(report.parser_inputs,report.input_generation,true);}
        catch(error){parser_inputs={status:'unknown',reason:String(error)};}
      } else parser_inputs={status:'unknown',reason:'parser input generation was not observed at this report location'};
    }
    const status=['drifted','missing','unknown'].find(value=>observations.some(row=>row.status===value))??
      (parser_inputs?.status==='retired'||observations.some(row=>row.status==='retired')?'missing':parser_inputs&&parser_inputs.status!=='available'?'unknown':'available');
    return {status,references:observations.length+(report.parser_inputs?.frames.length??0),observations,
      ...(parser_inputs?{parser_inputs}:{}),scope:'Listed originals only; not a new current verification or authority claim.'};
  }
  if(!report.input_generation)return inspectRows();
  try {
    path??=join(dirname(report.input_generation.path),'verification.json');
    // A historical copy can list independent files at new locations. Only
    // the original report can observe this producer's native dispositions.
    if (path!==join(dirname(report.input_generation.path),'verification.json') ||
        report.input_generation.path!==join(dirname(path),'retention.control')) return inspectRows();
    digest??=fileHash(path);
    const result=withNativeSourceObservation(report,path,digest,inspectRows);
    return result.status==='busy'?{status:'unknown',reason:'exclusive close in progress',references:rows.length}:result;
  } catch(error){return {status:'unknown',reason:String(error),references:rows.length};}
}

// This maintenance reader consumes the designated fixed governor's original
// .cpb/tasks revisions until the authorized project cutover.
export function observeScopeRevision(path) {
  const absolute=realpathSync(path),bytes=readFileSync(absolute),text=bytes.toString('utf8');
  demand(/\/\.cpb\/tasks\/[^/]+\/revisions\/\d+\.md$/.test(absolute),
    'scope signal requires the original formal Task revision path');
  const line=text.split('\n').find(row=>row.startsWith('model_json = '));
  demand(line&&text.startsWith('+++\n'),'missing formal revision envelope');
  const model=JSON.parse(JSON.parse(line.slice('model_json = '.length)));
  demand(absolute.endsWith('/tasks/'+model.task_id+'/revisions/'+model.revision+'.md'),
    'scope revision path/identity mismatch');
  return {path:absolute,digest:hash(bytes),model};
}

export function verificationRawArtifacts(directory,controls=[]) {
  return readdirSync(directory).filter(name=>name!=='verification.json'&&!controls.includes(join(directory,name))).sort().map(name=>{
    const path=join(directory,name),stat=statSync(path);
    demand(stat.isFile(),'unexpected verification artifact directory');
    return {path,digest:fileHash(path),bytes:stat.size};
  });
}

// The producing owner enumerates its required originals. This primitive only
// fingerprints that flat set; it does not crawl arbitrary evidence graphs.
export function artifactReferences(paths) {
  return [...new Set(paths)].sort().map(path=>{
    demand(path.startsWith('/'),'artifact path must be absolute');
    const stat=statSync(path);demand(stat.isFile(),'artifact is not a file');
    return {path,digest:fileHash(path),bytes:stat.size};
  });
}

const privateRunner=root=>join(root,'.keelume-local/runner');
const privateBuild=root=>join(privateRunner(root),'build');
const within=(path,root)=>path===root||path.startsWith(root+'/');
function physicalDirectories(path) {
  demand(isAbsolute(path)&&resolve(path)===path&&!path.includes('\0'),'output needs a canonical absolute path');
  let current='/';
  for(const part of path.slice(1).split('/').filter(Boolean)) {
    current=join(current,part);
    let stat;try{stat=lstatSync(current);}catch(error){if(error.code==='ENOENT')continue;throw error;}
    demand(stat.isDirectory()&&!stat.isSymbolicLink(),'output directory is linked or not a directory: '+current);
  }
}
function privateDirectory(path) {
  const stat=lstatSync(path);
  demand(stat.isDirectory()&&!stat.isSymbolicLink()&&(stat.mode&0o777)===0o700&&
    (process.getuid===undefined||stat.uid===process.getuid()),'private output owner/mode differs: '+path);
}
function privateIgnore(root) {
  const path=join(root,'.keelume-local/.gitignore');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try {const stat=fstatSync(fd);demand(stat.isFile()&&(stat.mode&0o777)===0o600&&
    (process.getuid===undefined||stat.uid===process.getuid())&&readFileSync(fd).equals(Buffer.from('*\n')),
    'private output ignore content/owner/mode differs');}finally{closeSync(fd);}
}
function outputPath(path,kind,root=ROOT,{prepared=true}={}) {
  physicalDirectories(path);
  demand(path!=='/'&&!within(root,path),'output cannot contain the checkout');
  const inside=within(path,root),allowed=kind==='build'?privateBuild(root):privateRunner(root);
  demand(!inside||within(path,allowed)&&!(kind==='run'&&within(path,privateBuild(root))),
    'output is not the exact managed private '+kind+' subtree');
  const parts=path.split('/');
  demand(!parts.some(part=>['.git','.cpb','.keelume','.codex','.agents','.aws'].includes(part)),
    'output is inside a protected location');
  let current=path;
  while(current!=='/') {
    if(existsSync(current)&&current!==root) {
      let marker=false;try{lstatSync(join(current,'.git'));marker=true;}catch(error){if(error.code!=='ENOENT')throw error;}
      demand(!marker,'output is inside a nested repository');
    }
    if(current===root)break;current=dirname(current);
  }
  if(inside&&prepared) {
    for(const directory of [join(root,'.keelume-local'),privateRunner(root),privateBuild(root)])privateDirectory(directory);
    privateIgnore(root);
  }
  return path;
}
export const assertRunnerBuildPath=(path,root=ROOT)=>outputPath(path,'build',root);
export const assertRunnerRunPath=(path,root=ROOT)=>outputPath(path,'run',root);

export function prepareRunnerOutput(environment=process.env,root=ROOT) {
  demand(realpathSync(root)===root&&execute('git',['rev-parse','--show-toplevel'],{cwd:root}).stdout.trim()===root,
    'managed output needs this physical checkout');
  const explicit=Object.hasOwn(environment,'CARGO_TARGET_DIR');
  const selected=explicit?environment.CARGO_TARGET_DIR:privateBuild(root);
  demand(typeof selected==='string'&&selected.length>0,'empty/invalid CARGO_TARGET_DIR');
  const project=selected===privateBuild(root),buildRoot=selected,runRoot=project?privateRunner(root):selected;
  demand(!Object.hasOwn(environment,'CARGO_BUILD_BUILD_DIR')||environment.CARGO_BUILD_BUILD_DIR===buildRoot,
    'CARGO_BUILD_BUILD_DIR conflicts with the selected build root');
  outputPath(buildRoot,'build',root,{prepared:false});outputPath(runRoot,'run',root,{prepared:false});
  if(within(buildRoot,root))demand(project,'unsupported checkout output leaf');
  // Check existing material before any creation; never rewrite a user's ignore.
  if(project) {
    for(const path of [join(root,'.keelume-local'),runRoot,buildRoot])if(existsSync(path))privateDirectory(path);
    if(existsSync(join(root,'.keelume-local/.gitignore')))privateIgnore(root);
    const privateRoot=join(root,'.keelume-local');
    if(!existsSync(privateRoot))mkdirSync(privateRoot,{mode:0o700});
    const ignore=join(privateRoot,'.gitignore');
    if(!existsSync(ignore)) {
      const fd=openSync(ignore,constants.O_WRONLY|constants.O_CREAT|constants.O_EXCL|constants.O_NOFOLLOW,0o600);
      try{writeSync(fd,Buffer.from('*\n'));}finally{closeSync(fd);}
    }
    for(const path of [runRoot,buildRoot])if(!existsSync(path))mkdirSync(path,{mode:0o700});
  } else mkdirSync(buildRoot,{recursive:true,mode:0o700});
  assertRunnerBuildPath(buildRoot,root);assertRunnerRunPath(runRoot,root);
  return {kind:project?'project_private':'external',buildRoot,runRoot,
    environment:{CARGO_TARGET_DIR:buildRoot,CARGO_BUILD_BUILD_DIR:buildRoot},
    limits:['Named path components and private file handles are checked; Node does not provide directory-relative openat creation or prevent every concurrent ancestor replacement.']};
}

export function producerDirectory(external,prefix) {
  assertRunnerRunPath(external);
  mkdirSync(external,{recursive:true,mode:0o700});
  const root=realpathSync(external);assertRunnerRunPath(root);
  return mkdtempSync(join(root,prefix));
}

// Small, synchronous reporting boundary for the existing compiler/build
// producers. Owners enumerate originals; this never searches output roots.
export function withProducerReport(path,details,work,beforeTerminal=null) {
  demand(path.startsWith('/')&&!existsSync(path),'producer report needs a fresh absolute path');
  const directory=realpathSync(dirname(path));
  assertRunnerRunPath(directory);
  const report={...details,producer_schema:1,path,pass:false,status:'running',
    steps:[],original_paths:[],producer_reports:[],required_originals:[],originals_complete:false};
  const started=performance.now();let value,failure;
  save(path,report);
  try {value=work(report);report.pass=true;}
  catch(error) {failure=error;report.error=String(error);}
  finally {
    report.originals_errors=[];
    for(const original of [...new Set(report.original_paths)]) {
      try {report.required_originals.push(...artifactReferences([original]));}
      catch(error) {report.originals_errors.push({path:original,error:String(error)});}
    }
    for(const child of [...new Set(report.producer_reports)]) {
      try {report.required_originals.push(...producerOriginals(child));}
      catch(error) {
        // Keep even an incomplete child's report reachable from the parent.
        if(existsSync(child))report.required_originals.push(...artifactReferences([child]));
        report.originals_errors.push({path:child,error:String(error)});
      }
    }
    const originals=new Map();
    for(const row of report.required_originals) {
      const prior=originals.get(row.path);
      if(prior&&(prior.digest!==row.digest||prior.bytes!==row.bytes))
        report.originals_errors.push({path:row.path,error:'producer original changed during acquisition'});
      else originals.set(row.path,row);
    }
    report.required_originals=[...originals.values()];
    report.originals_complete=report.originals_errors.length===0;
    report.pass&&=report.originals_complete&&report.steps.every(commandCompleted);
    report.status=report.pass?'completed':'failed';report.elapsed_ms=performance.now()-started;
    beforeTerminal?.(report);
    save(path,report);
  }
  if(failure)throw failure;
  demand(report.originals_complete,'producer originals incomplete; see '+path);
  demand(report.steps.every(commandCompleted),'producer command capture incomplete; see '+path);
  return value;
}

export function producerCommand(report,program,args,options={}) {
  if(!report) {
    const result=execute(program,args,options);
    demand(commandCompleted(result),`${program} did not produce a complete native result`);
    return result;
  }
  const log=options.log??report.path+'.command-'+report.steps.length;
  const paths=['json','stdout','stderr'].map(ext=>log+'.'+ext);
  demand(paths.every(path=>!report.original_paths.includes(path)),'duplicate producer log path');
  demand(paths.every(path=>path!==report.path&&!report.producer_reports.includes(path)&&!existsSync(path)),
    'producer log would overwrite a report or existing original');
  report.original_paths.push(...paths);
  const result=execute(program,args,{context:{producer:report.path,source:report.source?.digest??null},
    ...options,log,allowFailure:true});
  report.steps.push({...result,stdout:undefined,stderr:undefined,log});
  save(report.path,report);
  demand(commandCompleted(result),`${program} did not produce a complete native result; original output: ${log}`);
  if(!options.allowFailure)demand(result.status===0,
    `${program} failed; original output: ${log}`);
  return result;
}

export function producerOriginals(path) {
  demand(isAbsolute(path),'artifact path must be absolute');
  const fd=openSync(path,constants.O_RDONLY|constants.O_NONBLOCK);
  let claim;
  try {
    const before=fstatSync(fd,{bigint:true});
    demand(before.isFile(),'producer report is not a file: '+path);
    const source=readFileSync(fd),report=JSON.parse(source);
    demand(report.producer_schema===1&&report.path===path&&
      ['completed','failed'].includes(report.status)&&report.originals_complete===true&&
      Array.isArray(report.required_originals),'incomplete producer inventory: '+path);
    claim=claimArchitectureVerdict(report);
    for(const raw of report.required_originals) {
      const bytes=readFileSync(raw.path);
      demand(bytes.length===raw.bytes&&hash(bytes)===raw.digest,'producer original missing/drifted: '+raw.path);
    }
    // Bind the bytes actually used for the inventory. A second read of the
    // pathname could pair a replacement report with the preceding inputs.
    const after=statSync(path,{bigint:true});
    demand(before.dev===after.dev&&before.ino===after.ino&&before.ctimeNs===after.ctimeNs&&
      before.size===BigInt(source.length)&&before.size===after.size,'producer report changed during acquisition: '+path);
    return [{path,digest:hash(source),bytes:source.length},...report.required_originals];
  } finally {if(claim)closeSync(claim.fd);closeSync(fd);}
}

export function verifyTestBinaries(tests) {
  const binaries=new Map();
  for(const row of tests) {
    demand(!binaries.has(row.binary_path)||binaries.get(row.binary_path)===row.binary,
      'conflicting expected test binary digest');
    binaries.set(row.binary_path,row.binary);
  }
  for(const [path,digest] of binaries)demand(fileHash(path)===digest,'test binary changed: '+path);
  return {references:tests.length,unique_binaries:binaries.size};
}

// Ordinary documentation is nonzero validation, not Rust or a semantic proof.
// Only explicit Markdown links are checked; code examples are not live links.
export function verifyDocuments(paths,root=ROOT) {
  const checkout=resolve(root);
  const withinCheckout=target=>{
    const path=relative(checkout,target);
    return path!=='..'&&!path.startsWith('..'+sep)&&!isAbsolute(path);
  };
  const rows=[];
  for(const path of [...new Set(paths)].filter(path=>path.endsWith('.md')).sort()) {
    const absolute=resolve(checkout,path);
    demand(absolute!==checkout&&withinCheckout(absolute),'document outside checkout');
    if(!existsSync(absolute)){rows.push({path,status:'deleted',links:[]});continue;}
    const text=readFileSync(absolute,'utf8');
    demand(text.trim().length>0&&!text.includes('\0'),'empty/invalid Markdown '+path);
    const lines=text.split('\n');let fence=null;const prose=[];
    for(const line of lines) {
      const marker=line.match(/^\s{0,3}(\x60{3,}|~{3,})/);
      if(marker) {
        if(fence===null)fence=marker[1];
        else if(marker[1][0]===fence[0]&&marker[1].length>=fence.length)fence=null;
      } else if(fence===null)prose.push(line);
    }
    demand(fence===null,'unclosed Markdown fence '+path);
    const links=[];
    for(const match of prose.join('\n').matchAll(/\[[^\]\n]*\]\((<[^>\n]+>|[^\s)]+)(?:\s+"[^"]*")?\)/g)) {
      const link=match[1].replace(/^<|>$/g,'');
      if(/^[a-z][a-z0-9+.-]*:/i.test(link)||link.startsWith('#'))continue;
      const destination=decodeURIComponent(link.split('#')[0]).replace(/:\d+$/,'');
      demand(destination.length>0,'empty document link '+path);
      const target=resolve(dirname(absolute),destination);
      const local=withinCheckout(target);
      if(local)demand(existsSync(target),'missing document link '+path+' -> '+link);
      links.push({link,target,status:local?'checked':'external_locator_unchecked'});
    }
    rows.push({path,status:'checked',digest:hash(text),links});
  }
  demand(rows.length>0,'zero documentation witnesses');
  return {rows,limits:[
    'Markdown structure and explicit links lexically inside the resolved checkout only; external locators are recorded without existence checks.',
    'Lexical containment does not resolve symlinks; existing source reads and internal-target existence checks follow symlinks. This is not filesystem isolation or canonical authority.',
    'No whole-repository or inbound-link coverage; content/provenance applicability needs review, and actual consumers validate required external inputs.',
  ]};
}

export function setup(external,report=null,runRoot=external) {
  if(!report) {
    const path=join(producerDirectory(runRoot,'architecture-setup-'),'setup.json');
    return withProducerReport(path,{kind:'architecture-setup'},record=>setup(external,record,runRoot));
  }
  demand(Number(process.versions.node.split('.')[0])>=22,'Node.js 22+ is required');
  demand(external && external.startsWith('/'),'set CARGO_TARGET_DIR to an absolute external build directory');
  assertRunnerBuildPath(external);mkdirSync(external,{recursive:true,mode:0o700});
  external=realpathSync(external);assertRunnerBuildPath(external);
  const version=producerCommand(report,'rustc',[`+${PIN.release}`,'-vV']);
  for(const [label,value] of [['release',PIN.release],['commit-hash',PIN.commit],['host',PIN.host]]) demand(version.stdout.includes(`${label}: ${value}`),`compiler pin mismatch: ${label}`);
  const sysroot=producerCommand(report,'rustc',[`+${PIN.release}`,'--print','sysroot']).stdout.trim();
  demand(readdirSync(join(sysroot,'lib')).some(n=>n.startsWith('librustc_driver')&&n.endsWith('.dylib')),'install pinned rustc-dev with rustup component add rustc-dev --toolchain 1.97.1');
  demand(readdirSync(join(sysroot,'lib/rustlib',PIN.host,'lib')).some(n=>n.startsWith('librustc_middle-')&&n.endsWith('.rmeta')),'missing pinned rustc-dev metadata; run rustup component add rustc-dev --toolchain 1.97.1');
  const tool=join(external,'architecture-tool');assertRunnerBuildPath(tool);
  mkdirSync(tool,{recursive:true,mode:0o700});assertRunnerBuildPath(tool);
  const driver=join(tool,'driver');
  const source=join(ROOT,'tools/architecture/driver.rs');
  const compiler=join(sysroot,'bin/rustc');
  const identity={source:fileHash(source),compiler:fileHash(compiler),version:version.stdout,sysroot};
  let build=null;
  if(!existsSync(driver)||!existsSync(driver+'.json')||JSON.stringify(json(driver+'.json').identity)!==JSON.stringify(identity)) {
    assertRunnerBuildPath(tool);
    build=producerCommand(report,compiler,['--edition=2024',source,'-o',driver,'-C','prefer-dynamic','-C','rpath','-C',`link-arg=-Wl,-rpath,${sysroot}/lib`],{env:{RUSTC_BOOTSTRAP:'1'}});
    assertRunnerBuildPath(tool);save(driver+'.json',{identity,build,driver_digest:fileHash(driver)});
  }
  demand(json(driver+'.json').driver_digest===fileHash(driver),'driver binary changed since its build receipt');
  return {external,runRoot,driver,compiler,sysroot,identity,driver_digest:fileHash(driver),build,installation:'existing pinned rustc-dev; no download in this execution'};
}

// Shared by transport parsing and JSON graph projection: a decoded report must
// not bypass the same origin completeness/identity checks as a .facts file.
export function definitionOrigins(record) {
  demand(record.origin_schema===1&&Array.isArray(record.definitions),'missing/unsupported definition origin schema');
  demand(Number.isSafeInteger(record.definition_count)&&record.definition_count===record.definitions.length,'definition origin count mismatch');
  demand(Number.isSafeInteger(record.edge_count)&&record.edge_count===record.edges.length,'reference count mismatch');
  const definitions=new Map(),ids=new Set();
  for(const d of record.definitions) {
    demand(d&&Object.keys(d).sort().join(',')==='def_id,definition,kind,module,origin','malformed definition origin fields');
    demand(typeof d.def_id==='string'&&/^(0|[1-9][0-9]*)$/.test(d.def_id)&&!ids.has(d.def_id),'duplicate/malformed compiler definition identity');
    demand(typeof d.definition==='string'&&typeof d.module==='string'&&record.modules.includes(d.module)&&
      (d.definition===d.module||d.definition.startsWith(d.module+'::'))&&!definitions.has(d.definition),'duplicate/mismatched definition origin');
    demand(typeof d.kind==='string'&&d.kind.length>0&&['root','macro','ast-pass-test-harness','ast-pass-other','desugaring'].includes(d.origin),'unknown definition origin');
    if(d.origin==='ast-pass-test-harness')demand(record.test===true,'test-harness origin config mismatch');
    ids.add(d.def_id);definitions.set(d.definition,d);
  }
  for(const ref of record.edges) {
    demand(Object.keys(ref).sort().join(',')==='expanded,from,local,source,target,to'&&
      ['from','to','source','target'].every(k=>typeof ref[k]==='string'&&ref[k].length>0)&&
      typeof ref.expanded==='boolean'&&typeof ref.local==='boolean','malformed six-field reference');
    demand(definitions.get(ref.source)?.module===ref.from,`missing/mismatched source definition origin ${ref.source}`);
    if(ref.local)demand(definitions.get(ref.target)?.module===ref.to,`missing/mismatched target definition origin ${ref.target}`);
  }
  return definitions;
}

function decodeFacts(path,bytes) {
  const lines=bytes.toString('utf8').trimEnd().split('\n').map(line=>{
    const [kind,...fields]=line.split('\t');
    demand(fields.every(v=>/^(?:[a-f0-9]{2})*$/.test(v)),`malformed fact transport: ${path}`);
    return [kind,...fields.map(v=>Buffer.from(v,'hex').toString('utf8'))];
  });
  const all=kind=>lines.filter(l=>l[0]===kind).map(l=>l.slice(1));
  const one=kind=>{const rows=all(kind);demand(rows.length===1,`expected one ${kind} marker: ${path}`);return rows[0];};
  for(const [kind,count] of [['ORIGIN_SCHEMA',1],['DEFINITION_COUNT',1],['DEFINITION',5],['EDGE_COUNT',1],['EDGE',6],['CONFIG',3]])
    demand(all(kind).every(row=>row.length===count),`malformed ${kind} fact arity`);
  const count=kind=>{const row=one(kind);demand(/^(0|[1-9][0-9]*)$/.test(row[0]),`malformed ${kind}`);return Number(row[0]);};
  const originSchema=count('ORIGIN_SCHEMA'),definitionCount=count('DEFINITION_COUNT'),edgeCount=count('EDGE_COUNT');
  const [nonce,source,rules]=one('RUN'); const cwd=one('CWD')[0];const args=one('ARGS');
  const [debugAssertions,testMode,triple]=one('CONFIG');
  demand([debugAssertions,testMode].every(v=>['true','false'].includes(v)),'malformed compiler configuration boolean');
  const cfg=all('CFG').map(([key,value,present])=>{
    demand(key&&['true','false'].includes(present),'malformed compiler cfg fact');
    return [key,present==='true'?value:null];
  }).sort((a,b)=>JSON.stringify(a).localeCompare(JSON.stringify(b)));
  demand(cfg.length>0&&String(cfg.length)===one('CFG_COUNT')[0]&&new Set(cfg.map(c=>JSON.stringify(c))).size===cfg.length,'missing/duplicate compiler cfg facts');
  one('LATE_PASS_FINISHED');one('COMPILER_FINISHED');
  const nodes=all('NODE').map(r=>r[0]);demand(nodes.length>0,`empty module inventory: ${path}`);
  const cargo=Object.fromEntries(all('CARGO_ENV'));
  const value=flag=>args[args.indexOf(flag)+1];
  const inputs=new Map();
  for(const [p,...hashes] of [...all('SOURCE'),...all('INPUT')]) {
    const recorded=hashes.at(-1);
    demand(/^sha256=[a-f0-9]{64}$/.test(recorded),'missing compiler input digest: '+p);
    const digest=recorded.slice('sha256='.length);
    demand(!inputs.has(p)||inputs.get(p)===digest,'inconsistent compiler input digest: '+p);
    inputs.set(p,digest);
  }
  demand(inputs.size>0,`missing loaded inputs: ${path}`);
  const edges=all('EDGE').map(([from,to,source,target,expanded,local])=>{
    demand([expanded,local].every(v=>['true','false'].includes(v)),'malformed reference boolean');
    return {from,to,source,target,expanded:expanded==='true',local:local==='true'};
  });
  const result={path,nonce,source,rules,cwd,args,cargo,crate_name:value('--crate-name'),src:resolve(cwd,args.find(a=>a.endsWith('.rs'))),
    test:testMode==='true',debug_assertions:debugAssertions==='true',profile:debugAssertions==='true'?'debug':'release',
    triple,cfg,
    features:cfg.filter(([key])=>key==='feature').map(([,value])=>'feature='+JSON.stringify(value)).sort(),
    modules:nodes,edges,origin_schema:originSchema,definition_count:definitionCount,edge_count:edgeCount,
    definitions:all('DEFINITION').map(([def_id,definition,module,kind,origin])=>({def_id,definition,module,kind,origin})),
    inputs:[...inputs].map(([p,digest])=>({path:resolve(cwd,p),digest})),compiler_source_hashes:all('SOURCE'),
    environment_inputs:all('ENV_INPUT').map(([key,value,present])=>({key,value_hash:hash(value),present:present==='true'})),
    complete:true};
  definitionOrigins(result);
  return result;
}

function verifyLiveFacts(path,bytes) {
  const result=decodeFacts(path,bytes);
  for(const input of result.inputs)
    demand(fileHash(input.path)===input.digest,'compiler input digest mismatch: '+input.path);
  return result;
}

// Standalone analysis transfers the complete index. An embedded verdict registers
// its managed reader before compilation. Offline readers of that index share
// the same admission as its parent, including during failure diagnosis.
function claimArchitectureVerdict(report) {
  if(!report.verdict_owner)return null;
  const claim=acquireRunGeneration(report.verdict_owner);
  demand(claim.status==='acquired','managed verdict inputs are closed or busy; select standalone architecture for a durable full analysis');
  return claim;
}

export const parseFacts = path => {
  const index=join(dirname(dirname(path)),'analysis.json');
  const claim=basename(dirname(path))==='facts'&&existsSync(index)?claimArchitectureVerdict(json(index)):null;
  try{return verifyLiveFacts(path,readFileSync(path));}finally{if(claim)closeSync(claim.fd);}
};

// Offline rule drafting consumes compiler-recorded input digests. Acquisition
// checks those against live source. The original fact bytes bind both views.
export function readArchitectureAnalysis(path) {
  const report=json(path),claim=claimArchitectureVerdict(report);
  try {return decodeArchitectureAnalysis(report);}
  finally {if(claim)closeSync(claim.fd);}
}

function decodeArchitectureAnalysis(report) {
  if(['analysis_schema','producer_schema','pass','status','originals_complete'].some(key=>Object.hasOwn(report,key)))
    demand(report.pass===true&&report.status==='completed'&&report.originals_complete===true,
      'incomplete architecture producer report');
  if(report.analysis_schema===undefined) {
    demand(Array.isArray(report.results),'missing inline architecture results');
    return report;
  }
  demand(report.analysis_schema===2&&report.kind==='architecture-analysis'&&report.producer_schema===1&&
    isAbsolute(report.directory)&&report.path===join(report.directory,'analysis.json')&&
    Array.isArray(report.required_originals)&&Array.isArray(report.original_paths)&&
    !Object.hasOwn(report,'results'),'invalid or incomplete architecture analysis');
  const facts=report.required_originals.filter(row=>row.path.endsWith('.facts'));
  const paths=report.original_paths.filter(path=>path.endsWith('.facts'));
  demand(Number.isSafeInteger(report.invocations)&&report.invocations>0&&facts.length===report.invocations&&
    paths.length===facts.length&&new Set(paths).size===paths.length,'incomplete invocation inventory');
  const results=facts.map((row,index)=>{
    demand(row.path===paths[index]&&dirname(row.path)===join(report.directory,'facts'),
      'unbound compiler invocation: '+row.path);
    const bytes=readFileSync(row.path);
    demand(bytes.length===row.bytes&&hash(bytes)===row.digest,'compiler fact missing/drifted: '+row.path);
    const result=decodeFacts(row.path,bytes);
    demand(result.nonce===report.nonce&&result.source===report.source.digest&&result.rules===report.rulesDigest,
      'invocation run/source/config mismatch');
    return result;
  });
  return {...report,results};
}

export function targetKey(target){return `${target.package}/${target.kind}/${target.name}`;}
export function pairKey(target,test,profile){return `${targetKey(target)}/${test?'test':'normal'}/${profile}`;}
export function metadata(report=null,environment={}) {
  return JSON.parse(producerCommand(report,'cargo',[`+${PIN.release}`,'metadata','--offline','--locked','--no-deps','--format-version','1'],{env:environment,echoStdout:false}).stdout);
}
export function workspacePackageIdentity(pkg,root=ROOT) {
  const manifest=relative(root,pkg.manifest_path);
  demand(pkg.source==null&&manifest!==''&&!manifest.startsWith('../')&&!manifest.startsWith('/')&&manifest.endsWith('Cargo.toml'),'package is not a local workspace member');
  return 'workspace:'+JSON.stringify([pkg.name,pkg.version,manifest]);
}
export function inventory(meta,root=ROOT) {
  return meta.packages.flatMap(p=>p.targets.map(t=>({id:targetKey({package:p.name,kind:t.kind[0],name:t.name}),package:p.name,package_id:workspacePackageIdentity(p,root),package_version:p.version,manifest:relative(root,p.manifest_path),
    kind:t.kind[0],name:t.name,crate_name:t.name.replaceAll('-','_'),src:relative(root,t.src_path),test:t.test,doctest:t.doctest,features:p.features}))).sort((a,b)=>a.id.localeCompare(b.id));
}

// The pinned driver creates <its own PID>.facts exclusively. Its direct
// launcher records the device and inode of that exact PID on successful exit.
// A matching filename or a valid copy elsewhere is never a member receipt.
const managedDriverWrapper=`#!/bin/sh
set -eu
source_arg=no
crate_arg=no
for arg do
  case "$arg" in *.rs) source_arg=yes;; --crate-name) crate_arg=yes;; esac
done
if [ "$source_arg$crate_arg" != yesyes ]; then exec "$KEELUME_VERDICT_DRIVER" "$@"; fi
"$KEELUME_VERDICT_DRIVER" "$@" <&0 &
driver_pid=$!
wait "$driver_pid"
umask 077
set -C
/usr/bin/stat -f '%d %i %.9FB %.9Fm %.9Fc %z' "$KEELUME_ARCH_OUTPUT/$driver_pid.facts" > "$KEELUME_VERDICT_RECEIPTS/$driver_pid"
`;

function readVerdictFact(path,report,receipts) {
  const pid=/^([1-9][0-9]*)\.facts$/.exec(basename(path))?.[1];
  demand(pid,'unexpected managed compiler fact name');
  const receipt=join(receipts,pid);
  const [device,inode,birth,modified,changed,length]=readFileSync(receipt,'utf8').trim().split(' ');
  const stamp=seconds=>seconds?.replace('.','');
  const fd=openSync(path,constants.O_NOFOLLOW|constants.O_NONBLOCK|constants.O_RDONLY);
  try {
    const before=fstatSync(fd,{bigint:true}),bytes=readFileSync(fd),st=fstatSync(fd,{bigint:true});
    const named=lstatSync(path,{bigint:true}),parent=directoryIdentity(dirname(path));
    demand(st.isFile()&&st.nlink===1n&&before.ctimeNs===st.ctimeNs&&st.size===BigInt(bytes.length)&&
      device===String(st.dev)&&inode===String(st.ino)&&stamp(birth)===String(st.birthtimeNs)&&
      stamp(modified)===String(st.mtimeNs)&&stamp(changed)===String(st.ctimeNs)&&length===String(st.size)&&
      st.dev===named.dev&&st.ino===named.ino&&
      st.uid===BigInt(process.getuid())&&(st.mode&0o022n)===0n&&
      parent.device===report.verdict_facts.directory.device&&parent.inode===report.verdict_facts.directory.inode,
      'managed compiler fact identity differs: '+path);
    return {bytes,receipt,member:{path,device:String(st.dev),inode:String(st.ino),birth:String(st.birthtimeNs),
      changed:String(st.ctimeNs),modified:String(st.mtimeNs),bytes:bytes.length,parent_device:parent.device,parent_inode:parent.inode}};
  } finally {closeSync(fd);}
}

export function analyze(tool,rules,{commands,root=ROOT,source=sourceIdentity(root),packages=[],verdictOwner,
  directory=producerDirectory(tool.runRoot??tool.external,'architecture-run-')}={}) {
  let results;
  const completed=withProducerReport(join(directory,'analysis.json'),{kind:'architecture-analysis',analysis_schema:2,directory,source,...(verdictOwner?{verdict_owner:verdictOwner}:{})},report=>{
  const facts=join(directory,'facts');mkdirSync(facts,{mode:0o700});
  const nonce=randomUUID(),rulesDigest=hash(JSON.stringify(rules));
  Object.assign(report,{nonce,rulesDigest,cargo_packages:packages.map(p=>({id:p.id,name:p.name,version:p.version,manifest_path:p.manifest_path,source:p.source})),
    tool:{identity:tool.identity,driver_digest:tool.driver_digest,build:tool.build,installation:tool.installation},invocations:0});
  try {
  // Cargo fingerprints the path of its workspace wrapper. Bind the entry to
  // the verified driver bytes in both modes; only managed runs need PID receipts.
  const script=verdictOwner?managedDriverWrapper:'#!/bin/sh\nexec "$KEELUME_VERDICT_DRIVER" "$@"\n';
  const entry=join(dirname(tool.driver),(verdictOwner?'verdict-':'forward-')+tool.driver_digest+'-'+hash(script));
  demand(realpathSync(tool.driver)===tool.driver&&lstatSync(tool.driver).isFile()&&
    fileHash(tool.driver)===tool.driver_digest,'architecture driver identity differs');
  if(!existsSync(entry)) {
    const staged=join(dirname(entry),'compiler-entry-'+randomUUID());
    writeFileSync(staged,script,{flag:'wx',mode:0o700});
    try {
      try{linkSync(staged,entry);}catch(error){if(error.code!=='EEXIST')throw error;}
    } finally {unlinkSync(staged);}
  }
  demand(realpathSync(entry)===entry&&lstatSync(entry).isFile()&&readFileSync(entry,'utf8')===script,
    'compiler wrapper differs');
  const receipts=join(directory,'invocations');
  if(verdictOwner) {
    mkdirSync(receipts,{mode:0o700});
    report.verdict_facts=beginArchitectureFacts(facts,verdictOwner);
  }
  const environment={CARGO_TARGET_DIR:tool.external,CARGO_BUILD_BUILD_DIR:tool.external,RUSTC:tool.compiler,RUSTC_WORKSPACE_WRAPPER:entry,
    KEELUME_VERDICT_DRIVER:tool.driver,...(verdictOwner?{KEELUME_VERDICT_RECEIPTS:receipts}:{}),
    KEELUME_ARCH_OUTPUT:facts,KEELUME_ARCH_RUN:nonce,KEELUME_ARCH_SOURCE:source.digest,KEELUME_ARCH_RULES:rulesDigest};
  for(const [index,args] of commands.entries()) {
    console.error(`architecture: Cargo analysis ${index+1}/${commands.length}: ${args.join(' ')}`);
    producerCommand(report,'cargo',[`+${PIN.release}`,...args,'--offline','--locked','--target',PIN.host],{cwd:root,env:environment,log:join(directory,`cargo-${index}`)});
  }
  const paths=readdirSync(facts).filter(n=>n.endsWith('.facts')).sort().map(n=>join(facts,n));
  demand(paths.length>0,'Cargo succeeded with zero analyzer invocations');
  results=paths.map(path=>{
    const bound=verdictOwner?readVerdictFact(path,report,receipts):null;
    const bytes=bound?.bytes??readFileSync(path);
    const result=verifyLiveFacts(path,bytes);
    demand(result.nonce===nonce&&result.source===source.digest&&result.rules===rulesDigest,'invocation run/source/config mismatch');
    if(bound){report.verdict_facts.members.push(bound.member);report.original_paths.push(bound.receipt);}
    report.required_originals.push({path,digest:hash(bytes),bytes:bytes.length});
    return result;
  });
  const after=sourceIdentity(root);
  demand(after.digest===source.digest&&after.commit===source.commit,'candidate source/HEAD changed during analysis');
  demand(fileHash(tool.driver)===tool.driver_digest&&fileHash(tool.compiler)===tool.identity.compiler,'compiler/driver changed during analysis');
  report.invocations=results.length;
  return report;
  } finally {
    const paths=readdirSync(facts).filter(n=>n.endsWith('.facts')).sort().map(n=>join(facts,n));
    report.original_paths.push(...paths);
    if(report.invocations>0)
      demand(paths.length===results.length&&paths.every((path,i)=>path===results[i].path),'compiler fact set changed');
  }
  });
  return {...completed,results};
}

if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url)&&process.argv[2]==='--capture-child') {
  captureChild().catch(error=>{console.error(error.stack??String(error));process.exitCode=1;});
}
