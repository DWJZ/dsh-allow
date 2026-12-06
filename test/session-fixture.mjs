/**
 * Build one detached Session for a spec, the way the runtime builds a fresh one.
 *
 * Session construction takes writable Session data, so this assembles the header
 * and the (empty) log first and hands that data to `Session.fromData`. The result
 * is a real Session: every record a spec writes goes through the harness writer
 * exactly as it does in the product.
 */
import { ArraySessionData } from '@deepseek-ai/dsh-session-data'
import { buildSessionHeader, checkSessionLog } from '@deepseek-ai/dsh-session'
import { Session } from '@deepseek-ai/dsh-session-store'

/**
 * @param id - session identity.
 * @param meta - header fields a spec reads, such as the working directory.
 * @returns a detached Session with an empty log and no persistence.
 */
export function detachedSession(id, meta) {
  const header = buildSessionHeader(id, meta)
  const data = new ArraySessionData(checkSessionLog(id, header, [], undefined, 'snapshot'))
  return Session.fromData(data, { mode: 'create' })
}
