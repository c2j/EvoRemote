/**
 * Mars-V2 dsh session fence verify: for a given session id under a probe
 * volume, a fresh process must be unable to write-open a fenced session
 * (write ownership lost), reads must stay allowed, the fence sidecar and
 * log bytes must be unchanged. Emits one JSON line per invocation.
 *
 * Environment:
 *   DSH_REPO    deepseek-harness checkout root (built `lib/` required)
 *   DSH_PROBE_VOLUME  probe volume root (same layout the shipped
 *                   container-restart-probe.mjs uses)
 * Usage: node dsh_verify_session.mjs <sessionId>
 */
import { createHash } from 'node:crypto'
import { readFile, stat } from 'node:fs/promises'
import { hostname, release } from 'node:os'
import { join } from 'node:path'
import { pathToFileURL } from 'node:url'

const repo = process.env.DSH_REPO
if (!repo) throw new Error('DSH_REPO is required')
const volume = process.env.DSH_PROBE_VOLUME ?? '/probe/volume'
const cwd = join(volume, 'work', 'project')
const sessionsRoot = join(volume, 'home', 'sessions')
const id = process.argv[2]
if (!id) throw new Error('session id argument is required')

const { Context } = await import(pathToFileURL(join(repo, 'vendor/cordis/lib/index.js')).href)
const { SESSION_FORMAT_VERSION, SessionId } = await import(
  pathToFileURL(join(repo, 'packages/core/session/lib/index.js')).href
)
const { SessionOwnershipLostError } = await import(
  pathToFileURL(join(repo, 'packages/session/session-persistence/lib/index.js')).href
)
const JsonlSessionPersistence = await import(
  pathToFileURL(join(repo, 'packages/session/session-persistence-jsonl/lib/index.js')).href
)

const sessionId = SessionId(id)

function sha256(bytes) {
  return createHash('sha256').update(bytes).digest('hex')
}

const ctx = new Context()
await ctx.plugin(JsonlSessionPersistence, { root: sessionsRoot, compression: 'none' })
const persistence = ctx.sessionPersistence
try {
  const paths = {
    dir: JsonlSessionPersistence.sessionDir(sessionsRoot, cwd, sessionId),
    log: JsonlSessionPersistence.logPath(sessionsRoot, cwd, sessionId, 'none'),
  }
  let writeError = null
  let writeOpened = false
  try {
    const handle = await persistence.open(sessionId, 'write')
    writeOpened = true
    await handle.close()
  } catch (error) {
    writeError = error
  }
  let readAllowed = false
  let eventTypes = []
  const reader = await persistence.open(sessionId, 'read')
  try {
    eventTypes = (await reader.read(0)).events.map((event) => event.type)
    readAllowed = eventTypes.length > 0
  } finally {
    await reader.close()
  }
  const bytes = await readFile(paths.log)
  const fence = await JsonlSessionPersistence.readSessionFence(paths.dir, sessionId)
  process.stdout.write(
    `${JSON.stringify({
      phase: 'mars-v2-verify-session',
      pid: process.pid,
      hostname: hostname(),
      sessionId: id,
      writeOpened,
      writeRejected: writeError instanceof SessionOwnershipLostError,
      writeErrorName: writeError?.name ?? null,
      writeErrorIsOwnershipLost: writeError instanceof SessionOwnershipLostError,
      readAllowed,
      eventTypes,
      fence,
      logSha256: sha256(bytes),
      logSize: bytes.length,
      modes: {
        dir: ((await stat(paths.dir)).mode & 0o777).toString(8),
        log: ((await stat(paths.log)).mode & 0o777).toString(8),
        fence: ((await stat(JsonlSessionPersistence.fencePath(paths.dir))).mode & 0o777).toString(8),
      },
      kernel: process.platform,
      release: release(),
      node: process.version,
    })}\n`,
  )
} finally {
  await ctx.fiber.dispose()
}
