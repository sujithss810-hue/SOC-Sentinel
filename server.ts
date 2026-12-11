import 'dotenv/config';
import express from 'express';
import http from 'http';
import path from 'path';
import { WebSocket, WebSocketServer } from 'ws';
import type { SecurityEvent } from './src/types/soc';
import { DEMO_ORG_ID } from './src/services/demoData';
import { apiRateLimiter, securityHeaders } from './server/middleware/security';
import { createApiRouter } from './server/routes/api';

const PORT = Number(process.env.PORT || 3000);
const IS_PROD = process.env.NODE_ENV === 'production';

interface TrackedSocket extends WebSocket {
  channel: 'demo' | 'live';
  isAlive: boolean;
}

const DEMO_STREAM_TEMPLATES: Omit<SecurityEvent, 'id' | 'eventCode' | 'timestamp'>[] = [
  {
    orgId: DEMO_ORG_ID,
    source: 'Suricata',
    category: 'Suspicious Network',
    severity: 'high',
    sourceIp: '185.220.101.42',
    destinationIp: '10.40.12.8',
    sourceCountry: 'Russia',
    destinationCountry: 'Germany',
    hostname: 'edge-vpn-fra02.aegis.corp',
    message: 'DEMO STREAM: Repeated TLS ClientHello JA3 fingerprint associated with automated exploit scanner.',
    mitreTechnique: 'T1190',
    protocol: 'TLS',
    port: 443,
    isDemo: true,
  },
  {
    orgId: DEMO_ORG_ID,
    source: 'Wazuh',
    category: 'Brute Force',
    severity: 'critical',
    sourceIp: '91.214.124.77',
    destinationIp: '10.24.0.14',
    sourceCountry: 'Romania',
    destinationCountry: 'United States',
    hostname: 'dc-prod-01.aegis.corp',
    message: 'DEMO STREAM: Kerberos AS-REQ pre-authentication failure burst (24 attempts / 15s).',
    mitreTechnique: 'T1110.003',
    protocol: 'TCP',
    port: 88,
    isDemo: true,
  },
  {
    orgId: DEMO_ORG_ID,
    source: 'Suricata',
    category: 'DNS Anomaly',
    severity: 'medium',
    sourceIp: '10.88.1.40',
    destinationIp: '45.155.205.33',
    sourceCountry: 'Singapore',
    destinationCountry: 'Netherlands',
    hostname: 'app-settlement-03.aegis.corp',
    message: 'DEMO STREAM: Periodic 60s DNS TXT query to high-entropy subdomain on telemetry-sync.example.',
    mitreTechnique: 'T1071.004',
    protocol: 'DNS',
    port: 53,
    isDemo: true,
  },
  {
    orgId: DEMO_ORG_ID,
    source: 'Wazuh',
    category: 'File Integrity',
    severity: 'high',
    sourceIp: '10.40.15.20',
    destinationIp: '10.40.15.20',
    hostname: 'db-core-02.aegis.corp',
    message: 'DEMO STREAM: FIM monitor flagged attribute change on /etc/cron.d/db-maintenance.',
    mitreTechnique: 'T1053.003',
    protocol: 'LOCAL',
    port: 0,
    isDemo: true,
  },
  {
    orgId: DEMO_ORG_ID,
    source: 'CloudTrail',
    category: 'Authentication',
    severity: 'low',
    sourceIp: '10.72.9.11',
    destinationIp: '10.72.9.1',
    hostname: 'k8s-prod-tokyo-01',
    message: 'DEMO STREAM: Short-lived workload identity token refreshed for settlement microservice.',
    mitreTechnique: 'T1078.004',
    protocol: 'HTTPS',
    port: 443,
    isDemo: true,
  },
];

async function startServer() {
  const app = express();
  app.set('trust proxy', 1);
  app.use(securityHeaders);
  app.use(express.json({ limit: '1mb' }));

  const server = http.createServer(app);
  const wss = new WebSocketServer({ server, path: '/ws/events' });

  const broadcastEvent = (ev: SecurityEvent, channel: 'demo' | 'live') => {
    const payload = JSON.stringify({ type: 'security_event', channel, event: ev });
    wss.clients.forEach((client) => {
      const sock = client as TrackedSocket;
      if (sock.readyState === WebSocket.OPEN && sock.channel === channel) {
        sock.send(payload);
      }
    });
  };

  wss.on('connection', (ws, req) => {
    const sock = ws as TrackedSocket;
    const reqUrl = new URL(req.url || '/ws/events', `http://${req.headers.host || 'localhost'}`);
    sock.channel = reqUrl.searchParams.get('mode') === 'live' ? 'live' : 'demo';
    sock.isAlive = true;

    sock.send(
      JSON.stringify({
        type: 'connection_ack',
        channel: sock.channel,
        connectedAt: new Date().toISOString(),
        message:
          sock.channel === 'demo'
            ? 'WebSocket connected to SOC Sentinel Demonstration Stream (strictly separated from production telemetry).'
            : 'WebSocket connected to Live Telemetry Channel (awaiting configured Wazuh/Suricata webhooks).',
      }),
    );

    sock.on('pong', () => {
      sock.isAlive = true;
    });

    sock.on('message', (raw) => {
      try {
        const msg = JSON.parse(raw.toString()) as { type?: string; mode?: 'demo' | 'live' };
        if (msg.type === 'switch_mode' && (msg.mode === 'demo' || msg.mode === 'live')) {
          sock.channel = msg.mode;
          sock.send(
            JSON.stringify({
              type: 'mode_switched',
              channel: sock.channel,
              timestamp: new Date().toISOString(),
            }),
          );
        }
      } catch {
        // Ignore malformed client frames
      }
    });
  });

  // Heartbeat + clearly tagged demo stream only for clients subscribed to demo channel
  let demoIndex = 0;
  const streamTimer = setInterval(() => {
    let hasDemoSubscribers = false;
    wss.clients.forEach((client) => {
      const sock = client as TrackedSocket;
      if (!sock.isAlive) {
        sock.terminate();
        return;
      }
      sock.isAlive = false;
      sock.ping();
      if (sock.readyState === WebSocket.OPEN && sock.channel === 'demo') {
        hasDemoSubscribers = true;
      }
    });

    if (hasDemoSubscribers) {
      const tpl = DEMO_STREAM_TEMPLATES[demoIndex % DEMO_STREAM_TEMPLATES.length];
      demoIndex += 1;
      const ev: SecurityEvent = {
        ...tpl,
        id: `evt-ws-${Date.now()}-${demoIndex}`,
        eventCode: `EVT-${95000 + demoIndex}`,
        timestamp: new Date().toISOString(),
      };
      broadcastEvent(ev, 'demo');
    }
  }, 5500);

  wss.on('close', () => clearInterval(streamTimer));

  // Mount REST API routes
  app.use('/api', apiRateLimiter, createApiRouter(broadcastEvent));

  if (!IS_PROD) {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distDir = path.resolve(process.cwd(), 'dist');
    app.use(express.static(distDir));
    app.get('*', (_req, res) => {
      res.sendFile(path.join(distDir, 'index.html'));
    });
  }

  server.listen(PORT, '0.0.0.0', () => {
    console.log(`SOC Sentinel server listening on http://0.0.0.0:${PORT}`);
  });
}

startServer().catch((err) => {
  console.error('Failed to start SOC Sentinel server:', err);
  process.exit(1);
});
