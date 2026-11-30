import * as fs from 'node:fs';
import { Duplex } from 'node:stream';
import { Client as Ssh2Client, ConnectConfig } from 'ssh2';
import { SftpJumpHostConfig } from '../core/profiles';

export interface SshClientLike {
  on(event: 'ready', listener: () => void): this;
  on(event: 'error', listener: (err: Error) => void): this;
  connect(config: ConnectConfig): void;
  forwardOut(
    srcIP: string,
    srcPort: number,
    dstIP: string,
    dstPort: number,
    callback: (err: Error | undefined, stream: Duplex) => void,
  ): void;
  end(): void;
}

export interface JumpHostTunnelHandle {
  stream: Duplex;
  hopChainSummary: string;
  closeAll: () => Promise<void>;
}

export function buildSshConnectConfig(
  hop: SftpJumpHostConfig,
  upstreamSock?: Duplex,
): ConnectConfig {
  const cfg: ConnectConfig = {
    host: hop.host,
    port: hop.port ?? 22,
    username: hop.username,
    readyTimeout: hop.connectTimeoutMs ?? 15000,
  };
  if (hop.password !== undefined) {
    cfg.password = hop.password;
  }
  if (hop.privateKeyPem) {
    cfg.privateKey = hop.privateKeyPem;
  } else if (hop.privateKeyPath) {
    cfg.privateKey = fs.readFileSync(hop.privateKeyPath);
  }
  if (hop.passphrase !== undefined) {
    cfg.passphrase = hop.passphrase;
  }
  if (hop.agent) {
    cfg.agent = hop.agent;
  }
  if (upstreamSock) {
    cfg.sock = upstreamSock;
  }
  return cfg;
}

function connectSingleHop(
  client: SshClientLike,
  config: ConnectConfig,
  label: string,
): Promise<void> {
  return new Promise<void>((resolve, reject) => {
    let settled = false;
    client.on('ready', () => {
      if (!settled) {
        settled = true;
        resolve();
      }
    });
    client.on('error', (err: Error) => {
      if (!settled) {
        settled = true;
        reject(new Error(`Bastion SSH error on ${label}: ${err.message}`));
      }
    });
    try {
      client.connect(config);
    } catch (err) {
      if (!settled) {
        settled = true;
        reject(new Error(`Bastion SSH connect failed on ${label}: ${(err as Error).message}`));
      }
    }
  });
}

function forwardOutAsync(
  client: SshClientLike,
  dstHost: string,
  dstPort: number,
  label: string,
): Promise<Duplex> {
  return new Promise<Duplex>((resolve, reject) => {
    client.forwardOut('127.0.0.1', 0, dstHost, dstPort, (err, stream) => {
      if (err || !stream) {
        reject(
          new Error(
            `Bastion TCP forwardOut from ${label} to ${dstHost}:${dstPort} failed: ${err?.message ?? 'no stream returned'}`,
          ),
        );
        return;
      }
      resolve(stream);
    });
  });
}

/**
 * Establishes single-hop or multi-hop SSH Bastion / Jump Host TCP tunnel(s) via ssh2 forwardOut.
 * Cleans up every intermediate SSH client in reverse order on close or partial failure.
 */
export async function establishJumpHostTunnel(
  hops: readonly SftpJumpHostConfig[],
  finalTarget: { host: string; port: number },
  clientFactory: () => SshClientLike = () => new Ssh2Client() as unknown as SshClientLike,
): Promise<JumpHostTunnelHandle> {
  if (hops.length === 0) {
    throw new Error('establishJumpHostTunnel requires at least one jumpHost entry.');
  }

  const openedClients: SshClientLike[] = [];
  const openedStreams: Duplex[] = [];

  const cleanupReverse = async (): Promise<void> => {
    for (let i = openedStreams.length - 1; i >= 0; i--) {
      try {
        openedStreams[i].destroy();
      } catch {
        // Ignore stream teardown errors during cleanup
      }
    }
    for (let i = openedClients.length - 1; i >= 0; i--) {
      try {
        openedClients[i].end();
      } catch {
        // Ignore client end errors during cleanup
      }
    }
  };

  try {
    let upstreamStream: Duplex | undefined;
    const labels: string[] = [];

    for (let idx = 0; idx < hops.length; idx++) {
      const hop = hops[idx];
      const hopPort = hop.port ?? 22;
      const hopLabel = `${hop.username}@${hop.host}:${hopPort}`;
      labels.push(hopLabel);

      const client = clientFactory();
      openedClients.push(client);
      const connectCfg = buildSshConnectConfig(hop, upstreamStream);
      await connectSingleHop(client, connectCfg, hopLabel);

      const nextTarget =
        idx + 1 < hops.length
          ? { host: hops[idx + 1].host, port: hops[idx + 1].port ?? 22 }
          : finalTarget;

      upstreamStream = await forwardOutAsync(client, nextTarget.host, nextTarget.port, hopLabel);
      openedStreams.push(upstreamStream);
    }

    if (!upstreamStream) {
      throw new Error('Bastion tunnel failed to produce a target stream.');
    }

    labels.push(`${finalTarget.host}:${finalTarget.port}`);
    return {
      stream: upstreamStream,
      hopChainSummary: labels.join(' -> '),
      closeAll: cleanupReverse,
    };
  } catch (err) {
    await cleanupReverse();
    throw err;
  }
}
