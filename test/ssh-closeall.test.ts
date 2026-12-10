// closeAll lifecycle: closeAll is the dispose contract for the transport -
// after it, no live state may remain. liveClients tracks every opened Client
// by connect key; failing to clear it there kept references to dead clients
// alive after dispose.
import { describe, it, expect } from 'vitest';
import { SshTransport } from '../src/transports/ssh.js';

describe('closeAll', () => {
  it('clears liveClients so a disposed transport keeps no dead-client references', () => {
    const ssh = new SshTransport();
    const internals = ssh as unknown as { liveClients: Map<string, unknown> };
    internals.liveClients.set('testbox|192.0.2.10|u', { tag: 'client' });
    ssh.closeAll();
    expect(internals.liveClients.size).toBe(0);
  });
});