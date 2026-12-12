/** Type declarations for scripts/serve.mjs. */
import type { Server } from 'node:http'

export declare function createServer(options: {
  dir: string
  exportsDir?: string | null
  port?: number
  host?: string
  log?: object
}): { server: Server; dataDir: string; exportsDir: string | null }
