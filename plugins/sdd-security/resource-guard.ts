import { fail } from './workspace-guard.ts'
export const limits=Object.freeze({timeoutMs:300000,maxParallelShell:1,maxSearchEntries:4000,maxSearchBytes:8*1024*1024,maxFileBytes:256*1024,maxSearchMs:2000,maxResults:100})
export function timeout(value:unknown){if(value===undefined)return limits.timeoutMs;if(typeof value!=='number'||!Number.isFinite(value)||value<=0)fail('timeout_invalid');return Math.min(value,limits.timeoutMs)}
