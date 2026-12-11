import crypto from 'crypto';
import type { NextFunction, Request, Response } from 'express';
import rateLimit from 'express-rate-limit';
import helmet from 'helmet';
import type { UserRole } from '../../src/types/soc';
import { hasPermission, type SocPermission } from '../../src/utils/socLogic';

export const securityHeaders = helmet({
  // Allow AI Studio preview iframe while keeping strict MIME/XSS/referrer hardening
  frameguard: false,
  contentSecurityPolicy: false,
  crossOriginEmbedderPolicy: false,
  crossOriginOpenerPolicy: { policy: 'same-origin-allow-popups' },
  referrerPolicy: { policy: 'no-referrer' },
});

export const apiRateLimiter = rateLimit({
  windowMs: 60 * 1000,
  max: 180,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many API requests. Please wait a moment and retry.' },
});

export const authRateLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 40,
  standardHeaders: true,
  legacyHeaders: false,
  message: { error: 'Too many authentication attempts. Please try again later.' },
});

// Ephemeral CSPRNG fallback for session HMAC signing if SOC_SESSION_SECRET is unset
const SESSION_SECRET =
  process.env.SOC_SESSION_SECRET && process.env.SOC_SESSION_SECRET.length >= 16
    ? process.env.SOC_SESSION_SECRET
    : crypto.randomBytes(32).toString('hex');

export interface ServerSessionPayload {
  uid: string;
  email: string;
  displayName: string;
  orgId: string;
  role: UserRole;
  exp: number;
}

export function signSessionToken(payload: Omit<ServerSessionPayload, 'exp'>): string {
  const full: ServerSessionPayload = {
    ...payload,
    exp: Date.now() + 8 * 60 * 60 * 1000, // 8 hours
  };
  const body = Buffer.from(JSON.stringify(full)).toString('base64url');
  const sig = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(body)
    .digest('base64url');
  return `${body}.${sig}`;
}

export function verifySessionToken(token: string): ServerSessionPayload | null {
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expected = crypto
    .createHmac('sha256', SESSION_SECRET)
    .update(body)
    .digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) {
    return null;
  }
  try {
    const parsed = JSON.parse(Buffer.from(body, 'base64url').toString('utf8')) as ServerSessionPayload;
    if (!parsed.exp || parsed.exp < Date.now()) return null;
    return parsed;
  } catch {
    return null;
  }
}

export function hashPassword(password: string): string {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

export function verifyPassword(password: string, stored: string): boolean {
  const [salt, keyHex] = stored.split(':');
  if (!salt || !keyHex) return false;
  const derived = crypto.scryptSync(password, salt, 64);
  const storedBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

// SSRF Guard: blocks loopback, private RFC1918, link-local metadata endpoints
function isPrivateOrBlockedHost(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  const allowlisted = (process.env.ALLOWED_INTEGRATION_HOSTS || '')
    .split(',')
    .map((h) => h.trim().toLowerCase())
    .filter(Boolean);
  if (allowlisted.includes(lower)) return false;

  if (
    lower === 'localhost' ||
    lower === '::1' ||
    lower === '[::1]' ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower === 'metadata.google.internal'
  ) {
    return true;
  }

  const ipv4Match = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(lower);
  if (ipv4Match) {
    const [a, b] = [Number(ipv4Match[1]), Number(ipv4Match[2])];
    if (a === 127 || a === 10 || a === 0) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
  }

  if (lower.startsWith('fc') || lower.startsWith('fd') || lower.startsWith('fe80')) {
    return true;
  }

  return false;
}

export function validateExternalEndpointUrl(rawUrl: string): { ok: true; url: URL } | { ok: false; reason: string } {
  try {
    const parsed = new URL(rawUrl.trim());
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      return { ok: false, reason: 'Only http:// and https:// endpoints are permitted.' };
    }
    if (isPrivateOrBlockedHost(parsed.hostname)) {
      return {
        ok: false,
        reason:
          'Blocked internal/loopback/metadata host by SSRF protection. Add trusted appliance hosts to ALLOWED_INTEGRATION_HOSTS on the server if required.',
      };
    }
    return { ok: true, url: parsed };
  } catch {
    return { ok: false, reason: 'Invalid URL format.' };
  }
}

export interface AuthenticatedRequest extends Request {
  socUser?: {
    uid: string;
    email: string;
    orgId: string;
    role: UserRole;
  };
}

export function attachSocContext(req: AuthenticatedRequest, _res: Response, next: NextFunction): void {
  const authHeader = req.headers.authorization;
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    const verified = verifySessionToken(token);
    if (verified) {
      req.socUser = {
        uid: verified.uid,
        email: verified.email,
        orgId: verified.orgId,
        role: verified.role,
      };
    }
  }
  next();
}

export function requirePermission(permission: SocPermission) {
  return (req: AuthenticatedRequest, res: Response, next: NextFunction): void => {
    if (!req.socUser) {
      res.status(401).json({ error: 'Authentication required for this operation.' });
      return;
    }
    if (!hasPermission(req.socUser.role, permission)) {
      res.status(403).json({
        error: `Insufficient role privileges (${req.socUser.role}) for action ${permission}.`,
      });
      return;
    }
    next();
  };
}
