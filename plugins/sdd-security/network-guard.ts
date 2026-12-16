import { type Role,fail } from './workspace-guard.ts'
// Explicitly public documentation origins; no arbitrary URLs or query strings.
const hosts=new Set(['opencode.ai','docs.python.org','docs.pytest.org','docs.ollama.com','ollama.com','learn.microsoft.com','developer.mozilla.org','docs.github.com','github.com','raw.githubusercontent.com','react.dev','vite.dev','www.typescriptlang.org','fastapi.tiangolo.com','docs.trychroma.com','developer.nvidia.com','docs.nvidia.com','build.nvidia.com','nodejs.org','docs.npmjs.com','www.freedesktop.org','man7.org','ubuntu.com','documentation.ubuntu.com','docs.kernel.org','www.kernel.org','docs.rs','crates.io','registry.npmjs.org','pypi.org','www.rfc-editor.org','core.telegram.org'])
const sensitive=/\b(?:api[_ -]?key|password|passwd|secret|token|credential|authorization|bearer)\s*[:=]|(?:\/home\/|\/root\/|\/etc\/|\/proc\/|\.ssh\/|\.env\b|\b[0-9]{6}\b)|[A-Za-z0-9_-]{32,}/i
export function checkNetwork(tool:string,value:unknown,role:Role){
  if(role!=='docs-researcher')fail('network_role')
  if(typeof value!=='string'||!value||value.length>500||sensitive.test(value)||/[\x00-\x1f]/.test(value))fail('network_sensitive_input')
  if(tool==='websearch')return
  let u:URL;try{u=new URL(value)}catch{fail('network_url')}
  if(u.protocol!=='https:'||u.username||u.password||u.port||u.search||u.hash||!hosts.has(u.hostname)||sensitive.test(decodeURIComponent(u.pathname)))fail('network_origin')
}
