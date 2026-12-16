import { Plugin } from "@opencode/plugin"
import { setup, type Context } from "./runtime.ts"
export default Plugin.define({id:"local.sdd-remote",async setup(ctx){return setup(ctx as unknown as Context)}})
