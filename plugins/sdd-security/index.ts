import { Plugin } from '@opencode/plugin'
import { setup, type SecurityContext } from './runtime.ts'
export default Plugin.define({id:'local.sdd-security',async setup(ctx){return setup(ctx as unknown as SecurityContext)}})
