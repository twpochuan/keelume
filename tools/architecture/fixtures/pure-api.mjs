// Small compiler controls prove the finite API guard, not source spellings.
import {realpathSync} from 'node:fs';
import {isAbsolute,join} from 'node:path';
import {ROOT,PIN,demand,producerDirectory,withProducerReport,producerCommand,assertRunnerBuildPath} from '../runner.mjs';
import {productEnvironment} from '../installed-binary.mjs';
import {pureCoreClippyEnvironment} from '../check.mjs';

const compiler=process.env.RUSTC,output=process.env.CARGO_TARGET_DIR,argsIn=process.argv.slice(2);
demand(argsIn.length===0||argsIn.length===2&&argsIn[0]==='--report','pure-api accepts only --report PATH');
const path=argsIn[1]??join(producerDirectory(output,'pure-api-'),'summary.json');
const summary=withProducerReport(path,{kind:'pure-api'},report=>{
const execute=(program,args,options)=>producerCommand(report,program,args,options);
demand(compiler&&isAbsolute(compiler),'pure API witness needs the pinned absolute RUSTC');
demand(output&&isAbsolute(output),'pure API witness needs external CARGO_TARGET_DIR');
const external=realpathSync(output);
assertRunnerBuildPath(external);
const alternate=join(ROOT,'tools/architecture/fixtures/pure-api/alternate-config');
const incoming={...productEnvironment(external,compiler),CLIPPY_CONF_DIR:alternate};
const env=pureCoreClippyEnvironment(incoming);
const version=execute(compiler,['-vV'],{env}).stdout;
for(const [key,value] of [['release',PIN.release],['commit-hash',PIN.commit],['host',PIN.host]])
  demand(version.includes(`${key}: ${value}`),'pure API compiler mismatch: '+key);
const args=[`+${PIN.release}`,'clippy','--manifest-path',join(ROOT,'tools/architecture/fixtures/pure-api/Cargo.toml'),'--lib','--offline','--locked','--target',PIN.host,'--message-format=json'];
const positive=execute('cargo',[...args,'--','-D','clippy::disallowed_methods'],{env,echoStdout:false});
// Demonstrate that the alternate policy really disables these restrictions.
// Keep that control's Cargo artifacts separate from the reviewed configuration.
const alternateTarget=join(external,'pure-api-alternate-config');
const control=execute('cargo',[...args,'--features','impure','--','-D','clippy::disallowed_methods'],{
  env:{...productEnvironment(alternateTarget,compiler),CLIPPY_CONF_DIR:alternate},echoStdout:false,
});
const negative=execute('cargo',[...args,'--features','impure','--','-D','clippy::disallowed_methods'],{env,echoStdout:false,allowFailure:true});
const diagnostics=negative.stdout.split('\n').filter(Boolean).map(line=>JSON.parse(line))
  .filter(row=>row.reason==='compiler-message'&&row.message.level==='error'&&row.message.code?.code==='clippy::disallowed_methods');
demand(negative.status!==0,'impure API fixture unexpectedly passed');
demand(diagnostics.length===5,'expected all five disallowed API diagnostics');
demand(new Set(diagnostics.flatMap(row=>row.message.spans.filter(s=>s.is_primary).map(s=>s.line_start))).size===5,'expected five distinct forbidden call sites');
Object.assign(report,{positive_status:positive.status,alternate_config_control_status:control.status,negative_status:negative.status,forbidden_calls:diagnostics.length,scope:'Finite five-API guard and configuration binding; not transitive purity or product acceptance'});
return report;
});
console.log(JSON.stringify({pass:summary.pass,report:path,forbidden_calls:summary.forbidden_calls,elapsed_ms:summary.elapsed_ms,scope:summary.scope}));
