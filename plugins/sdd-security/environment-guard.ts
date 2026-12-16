// OpenCode provides a mutable environment map. Explicitly remove inherited entries
// as well as additions. This is hygiene, not a Linux security boundary.
export function scrubEnv(env:Record<string,string|undefined>){
  for(const k of new Set([...Object.keys(process.env),...Object.keys(env)]))env[k]=undefined
  Object.assign(env,{PATH:'/usr/bin:/bin',LANG:'C.UTF-8',LC_ALL:'C.UTF-8',TZ:'UTC',CI:'1',PYTHONDONTWRITEBYTECODE:'1',PYTHONNOUSERSITE:'1',GIT_CONFIG_NOSYSTEM:'1',GIT_CONFIG_GLOBAL:'/dev/null',GIT_TERMINAL_PROMPT:'0',GIT_PAGER:'cat',GIT_OPTIONAL_LOCKS:'0',NPM_CONFIG_OFFLINE:'true',NPM_CONFIG_AUDIT:'false',NPM_CONFIG_FUND:'false',UV_THREADPOOL_SIZE:'2',OMP_NUM_THREADS:'2',OPENBLAS_NUM_THREADS:'2',MKL_NUM_THREADS:'2'})
}
