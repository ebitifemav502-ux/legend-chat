import 'dotenv/config';
import express from 'express';
import helmet from 'helmet';
import { rateLimit } from 'express-rate-limit';
import { createClient } from '@supabase/supabase-js';
import WebSocket from 'ws';
import { AccessToken } from 'livekit-server-sdk';
import { createHash, randomUUID, createHmac, timingSafeEqual } from 'node:crypto';
import { fileURLToPath } from 'node:url';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

const root = path.dirname(fileURLToPath(import.meta.url));
const app = express();
const host = process.env.HOST || '0.0.0.0';
const port = Number(process.env.PORT || 8000);
// Source-level safety latch: an environment flag alone must not issue media tokens before the licensed iOS/Safari on-device pipeline is implemented and tested.
const ON_DEVICE_CHARACTER_PIPELINE_IMPLEMENTED = false;
const env = {
  supabaseUrl: process.env.SUPABASE_URL || '',
  supabaseAnonKey: process.env.SUPABASE_ANON_KEY || process.env.SUPABASE_PUBLISHABLE_KEY || '',
  supabaseServiceRoleKey: process.env.SUPABASE_SERVICE_ROLE_KEY || '',
  authRedirectUrl: process.env.AUTH_REDIRECT_URL || '',
  livekitUrl: process.env.LIVEKIT_URL || '',
  livekitApiKey: process.env.LIVEKIT_API_KEY || '',
  livekitApiSecret: process.env.LIVEKIT_API_SECRET || '',
  characterTransformsEnabled: process.env.CHARACTER_TRANSFORMS_ENABLED === 'true' && ON_DEVICE_CHARACTER_PIPELINE_IMPLEMENTED,
  paystackSecretKey: process.env.PAYSTACK_SECRET_KEY || '',
  paystackWebhookSecret: process.env.PAYSTACK_WEBHOOK_SECRET || '',
  paystackCallbackUrl: process.env.PAYSTACK_CALLBACK_URL || '',
  paystackReturnUrl: process.env.PAYSTACK_RETURN_URL || '',
  paystackAllowedCurrencies: new Set((process.env.PAYSTACK_ALLOWED_CURRENCIES || '').split(',').map(value => value.trim().toUpperCase()).filter(value => /^[A-Z]{3}$/.test(value))),
};

// Set TRUST_PROXY_HOPS only to the actual number of trusted proxies in front of this app.
const proxyHops = Number(process.env.TRUST_PROXY_HOPS || 0);
if (Number.isInteger(proxyHops) && proxyHops > 0) app.set('trust proxy', proxyHops);
app.disable('x-powered-by');
// Inline scripts and the Arena preview iframe are allowed in this scaffold; add a nonce-based CSP and frame-ancestors policy before production.
app.use(helmet({ contentSecurityPolicy: false, crossOriginEmbedderPolicy: false, frameguard: false }));
app.use(express.json({
  limit: '32kb',
  verify(req, _res, buffer) {
    if (req.path === '/api/payments/paystack/webhook') req.rawBody = Buffer.from(buffer);
  },
}));

const serviceClient = env.supabaseUrl && env.supabaseServiceRoleKey
  ? createClient(env.supabaseUrl, env.supabaseServiceRoleKey, {
      auth: { autoRefreshToken: false, persistSession: false, detectSessionInUrl: false },
      realtime: { transport: WebSocket },
    })
  : null;

function isSafeConfiguredUrl(value) {
  try {
    const url = new URL(value);
    const secure = url.protocol === 'https:' || (url.protocol === 'http:' && ['localhost','127.0.0.1'].includes(url.hostname));
    return secure && !url.username && !url.password;
  } catch (_) { return false; }
}

function giftPaymentsEnabled() {
  return Boolean(
    serviceClient
    && env.paystackSecretKey
    && env.paystackWebhookSecret.startsWith('whsec_')
    && env.paystackAllowedCurrencies.size > 0
    && isSafeConfiguredUrl(env.paystackCallbackUrl)
    && isSafeConfiguredUrl(env.paystackReturnUrl)
  );
}

const tokenLimiter = rateLimit({
  windowMs: 60_000,
  limit: 20,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'Too many call-token requests. Try again shortly.' },
});

const liveManageLimiter = rateLimit({
  windowMs: 60_000,
  limit: 8,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'Too many live-room requests. Try again shortly.' },
});

const giftLimiter = rateLimit({
  windowMs: 60_000,
  limit: 12,
  standardHeaders: 'draft-8',
  legacyHeaders: false,
  message: { error: 'Too many gift-payment requests. Try again shortly.' },
});

const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;

async function getSignedInUser(req) {
  const authorization = req.get('authorization') || '';
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) return { user: null };
  const { data, error } = await serviceClient.auth.getUser(match[1]);
  return { user: error ? null : data?.user || null };
}

function safeHexEqual(expectedHex, actualHex) {
  if (!/^[0-9a-f]{128}$/i.test(expectedHex || '') || !/^[0-9a-f]{128}$/i.test(actualHex || '')) return false;
  return timingSafeEqual(Buffer.from(expectedHex, 'hex'), Buffer.from(actualHex, 'hex'));
}

function verifyPaystackWebhookSignature(req) {
  if (!Buffer.isBuffer(req.rawBody)) return false;
  const currentHeader = req.get('paystack-signature') || '';
  if (currentHeader && env.paystackWebhookSecret) {
    let timestamp = null;
    const candidates = [];
    for (const field of currentHeader.split(',')) {
      const splitAt = field.indexOf('=');
      if (splitAt < 0) continue;
      const key = field.slice(0, splitAt).trim();
      const value = field.slice(splitAt + 1).trim();
      if (key === 't') {
        if (timestamp !== null || !/^\d+$/.test(value)) { timestamp = null; candidates.length = 0; break; }
        timestamp = Number(value);
      } else if (key === 'v1') {
        const colon = value.indexOf(':');
        if (colon >= 0) candidates.push(value.slice(colon + 1));
        else candidates.push(value);
      }
    }
    const now = Math.floor(Date.now() / 1000);
    if (timestamp !== null && Math.abs(now - timestamp) <= 300 && candidates.length) {
      const expected = createHmac('sha512', env.paystackWebhookSecret)
        .update(`${timestamp}.`)
        .update(req.rawBody)
        .digest('hex');
      if (candidates.some(candidate => safeHexEqual(expected, candidate))) return true;
    }
  }

  // Compatibility with Paystack's legacy x-paystack-signature while the integration's secret key remains active.
  const legacyHeader = req.get('x-paystack-signature') || '';
  if (legacyHeader && env.paystackSecretKey) {
    const expected = createHmac('sha512', env.paystackSecretKey).update(req.rawBody).digest('hex');
    if (safeHexEqual(expected, legacyHeader)) return true;
  }
  return false;
}

async function paystackRequest(pathname, body) {
  const response = await fetch(`https://api.paystack.co${pathname}`, {
    method: body === undefined ? 'GET' : 'POST',
    headers: { Authorization: `Bearer ${env.paystackSecretKey}`, 'Content-Type': 'application/json' },
    body: body === undefined ? undefined : JSON.stringify(body),
    signal: AbortSignal.timeout(12_000),
  });
  let payload = null;
  try { payload = await response.json(); } catch (_) {}
  if (!response.ok || payload?.status !== true) {
    const error = new Error('Paystack did not accept the payment request.');
    error.statusCode = response.status;
    throw error;
  }
  return payload.data;
}

function giftReturnUrl(status) {
  try {
    const url = new URL(env.paystackReturnUrl);
    url.searchParams.set('gift_status', status);
    return url.toString();
  } catch (_) {
    return '/?gift_status=failed';
  }
}

async function finalizePaystackGift(reference) {
  const { data: order, error: orderError } = await serviceClient
    .from('gift_orders')
    .select('id,buyer_id,host_id,stream_id,product_id,quantity,currency,amount_minor,status,payment_provider,provider_reference')
    .eq('provider_reference', reference)
    .eq('payment_provider', 'paystack')
    .maybeSingle();
  if (orderError) throw new Error('Gift order lookup failed.');
  if (!order) return { found: false, paid: false, status: 'not_found' };

  const transaction = await paystackRequest(`/transaction/verify/${encodeURIComponent(reference)}`);
  if (transaction.reference !== order.provider_reference) throw new Error('Paystack reference did not match the gift order.');
  const providerStatus = String(transaction.status || '').toLowerCase();
  if (providerStatus !== 'success') {
    if (['failed','abandoned','reversed'].includes(providerStatus) && order.status === 'pending') {
      const { error: failError } = await serviceClient.from('gift_orders').update({ status: 'failed' }).eq('id', order.id).eq('status', 'pending');
      if (failError) console.error('[paystack-verify] failed-order update failed', { code: failError.code || 'unknown' });
    }
    return { found: true, paid: false, status: providerStatus || 'pending' };
  }

  let providerMetadata = transaction.metadata || {};
  if (typeof providerMetadata === 'string') {
    try { providerMetadata = JSON.parse(providerMetadata); } catch (_) { providerMetadata = {}; }
  }
  const expectedAmount = BigInt(String(order.amount_minor));
  const receivedAmount = BigInt(String(transaction.amount));
  const expectedCurrency = String(order.currency).trim().toUpperCase();
  const receivedCurrency = String(transaction.currency || '').trim().toUpperCase();
  if (receivedAmount !== expectedAmount || receivedCurrency !== expectedCurrency || transaction.channel !== 'card') {
    throw new Error('Verified Paystack card payment did not match the stored gift order.');
  }
  if (String(providerMetadata.gift_order_id || '') !== order.id) {
    throw new Error('Paystack metadata did not match the gift order.');
  }

  const { data: credit, error: creditError } = await serviceClient.rpc('complete_paystack_gift_order', {
    p_provider_reference: order.provider_reference,
    p_amount_minor: expectedAmount.toString(),
    p_currency: expectedCurrency,
  });
  if (creditError) {
    console.error('[paystack-verify] gift ledger credit failed', { code: creditError.code || 'unknown' });
    throw new Error('Payment was verified but the gift ledger could not be updated.');
  }
  return { found: true, paid: true, status: 'success', orderId: typeof credit === 'string' ? credit : order.id };
}

app.get('/api/health', (_req, res) => {
  res.set('Cache-Control', 'no-store').json({
    ok: true,
    authConfigured: Boolean(env.supabaseUrl && env.supabaseAnonKey),
    supabaseAdminConfigured: Boolean(env.supabaseUrl && env.supabaseServiceRoleKey),
    livekitConfigured: Boolean(env.livekitUrl && env.livekitApiKey && env.livekitApiSecret),
    characterTransformsEnabled: env.characterTransformsEnabled,
    giftPaymentsConfigured: giftPaymentsEnabled(),
  });
});

// Only public values are returned here. Never include SUPABASE_SERVICE_ROLE_KEY or a LiveKit secret.
app.get('/api/config', (_req, res) => {
  const config = {
    apiBase: '/api',
    supabaseUrl: env.supabaseUrl || null,
    supabaseAnonKey: env.supabaseAnonKey || null,
    livekitUrl: env.livekitUrl || null,
    characterTransformsEnabled: env.characterTransformsEnabled,
    giftCheckoutEnabled: giftPaymentsEnabled(),
  };
  if (env.authRedirectUrl) config.redirectUrl = env.authRedirectUrl;
  res.set('Cache-Control', 'no-store').json(config);
});

app.post('/api/livekit/token', tokenLimiter, async (req, res) => {
  if (!serviceClient) return res.status(503).json({ error: 'Supabase server credentials are not configured.' });
  if (!env.livekitUrl || !env.livekitApiKey || !env.livekitApiSecret) {
    return res.status(503).json({ error: 'LiveKit server credentials are not configured.' });
  }
  if (!env.characterTransformsEnabled) {
    return res.status(503).json({ error: 'Avatar and voice processing are not connected; no call token will be issued.' });
  }

  const authorization = req.get('authorization') || '';
  const match = authorization.match(/^Bearer\s+(.+)$/i);
  if (!match) return res.status(401).json({ error: 'A signed-in Legend Chat session is required.' });

  const peerUserId = String(req.body?.peerUserId || '').trim();
  const callMode = String(req.body?.mode || 'video');
  if (!['voice','video'].includes(callMode)) return res.status(400).json({ error: 'mode must be voice or video.' });
  const uuidPattern = /^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i;
  if (!uuidPattern.test(peerUserId)) return res.status(400).json({ error: 'peerUserId must be a valid account ID.' });

  try {
    const { data: userResult, error: userError } = await serviceClient.auth.getUser(match[1]);
    const user = userResult?.user;
    if (userError || !user?.id) return res.status(401).json({ error: 'The Legend Chat session is invalid or expired.' });
    if (user.id === peerUserId) return res.status(400).json({ error: 'A call needs another participant.' });

    // Room names are derived on the server; clients cannot pick arbitrary rooms.
    const [userLow, userHigh] = [user.id, peerUserId].sort();
    const { data: friendship, error: friendshipError } = await serviceClient
      .from('friendships')
      .select('user_low,user_high')
      .eq('user_low', userLow)
      .eq('user_high', userHigh)
      .maybeSingle();
    if (friendshipError) {
      console.error('[livekit-token] friendship lookup failed', { code: friendshipError.code || 'unknown' });
      return res.status(503).json({ error: 'Friendship authorization could not be checked.' });
    }
    if (!friendship) return res.status(403).json({ error: 'Accept a friend request before starting a private call.' });

    const requiredAssetTypes = callMode === 'voice' ? ['voice'] : ['image','voice'];
    const { data: assets, error: assetError } = await serviceClient
      .from('character_assets')
      .select('asset_type,rights_attested')
      .eq('owner_id', user.id)
      .in('asset_type', requiredAssetTypes);
    if (assetError) {
      console.error('[livekit-token] character-asset check failed', { code: assetError.code || 'unknown' });
      return res.status(503).json({ error: 'Character asset permissions could not be checked.' });
    }
    const confirmedAssets = new Set((assets || []).filter(asset => asset.rights_attested === true).map(asset => asset.asset_type));
    if (!requiredAssetTypes.every(type => confirmedAssets.has(type))) {
      return res.status(403).json({ error: 'Save rights-confirmed character assets for this call mode first.' });
    }

    const roomDigest = createHash('sha256').update(`legendchat:1to1:${userLow}:${userHigh}`).digest('hex').slice(0, 32);
    const roomName = `legendchat-1to1-${roomDigest}`;
    const accessToken = new AccessToken(env.livekitApiKey, env.livekitApiSecret, {
      identity: user.id,
      ttl: '10m',
    });
    accessToken.addGrant({
      roomJoin: true,
      room: roomName,
      canPublish: true,
      canSubscribe: true,
      canPublishData: true,
    });
    const jwt = await accessToken.toJwt();
    return res.json({ serverUrl: env.livekitUrl, roomName, token: jwt, expiresIn: 600 });
  } catch (error) {
    console.error('[livekit-token] token issuance failed', { name: error?.name || 'Error' });
    return res.status(500).json({ error: 'Could not issue a LiveKit call token.' });
  }
});

// Host creates a stream after saving image + voice assets with rights attestations.
// The UI must obtain a short-lived host token separately and publish through the LiveKit client.
app.get('/api/livekit/live/streams', liveManageLimiter, async (req, res) => {
  if (!serviceClient) return res.status(503).json({ error: 'Supabase server credentials are not configured.' });
  try {
    const { user } = await getSignedInUser(req);
    if (!user?.id) return res.status(401).json({ error: 'A signed-in Legend Chat session is required.' });
    const { data: streams, error } = await serviceClient
      .from('live_streams')
      .select('id,host_id,title,started_at')
      .eq('status', 'live')
      .order('started_at', { ascending: false })
      .limit(100);
    if (error) {
      console.error('[live-stream-list] query failed', { code: error.code || 'unknown' });
      return res.status(503).json({ error: 'Could not load live rooms.' });
    }
    const hostIds = [...new Set((streams || []).map(stream => stream.host_id))];
    const profiles = hostIds.length
      ? await serviceClient.from('profiles').select('id,display_name,avatar_url').in('id', hostIds)
      : { data: [], error: null };
    if (profiles.error) {
      console.error('[live-stream-list] profile lookup failed', { code: profiles.error.code || 'unknown' });
      return res.status(503).json({ error: 'Could not load live-room hosts.' });
    }
    const names = new Map((profiles.data || []).map(profile => [profile.id, { name: profile.display_name, avatarUrl: profile.avatar_url }]));
    return res.json({ streams: (streams || []).map(stream => ({
      id: stream.id,
      title: stream.title,
      startedAt: stream.started_at,
      host: names.get(stream.host_id) || { name: 'Legend Chat member', avatarUrl: null },
    })) });
  } catch (error) {
    console.error('[live-stream-list] request failed', { name: error?.name || 'Error' });
    return res.status(500).json({ error: 'Could not load live rooms.' });
  }
});

app.post('/api/livekit/live/streams', liveManageLimiter, async (req, res) => {
  if (!env.characterTransformsEnabled) return res.status(503).json({ error: 'Avatar and voice processing are not connected; no broadcast will be created.' });
  if (!serviceClient) return res.status(503).json({ error: 'Supabase server credentials are not configured.' });
  if (!env.livekitUrl || !env.livekitApiKey || !env.livekitApiSecret) {
    return res.status(503).json({ error: 'LiveKit server credentials are not configured.' });
  }
  try {
    const { user } = await getSignedInUser(req);
    if (!user?.id) return res.status(401).json({ error: 'A signed-in Legend Chat session is required.' });
    const title = String(req.body?.title || '').trim().slice(0,100);
    if (title.length < 1) return res.status(400).json({ error: 'A live-room title is required.' });

    const { data: assets, error: assetError } = await serviceClient
      .from('character_assets')
      .select('asset_type,rights_attested')
      .eq('owner_id', user.id);
    if (assetError) {
      console.error('[live-stream-create] asset check failed', { code: assetError.code || 'unknown' });
      return res.status(503).json({ error: 'Character asset permissions could not be checked.' });
    }
    const confirmed = new Set((assets || []).filter(asset => asset.rights_attested === true).map(asset => asset.asset_type));
    if (!confirmed.has('image') || !confirmed.has('voice')) {
      return res.status(403).json({ error: 'Save a rights-confirmed character image and voice sample before going live.' });
    }

    const roomName = `legendchat-live-${createHash('sha256').update(`${user.id}:${randomUUID()}`).digest('hex').slice(0,32)}`;
    const { data: stream, error: insertError } = await serviceClient
      .from('live_streams')
      .insert({ host_id: user.id, title, room_name: roomName, status: 'live', disclosure_version: 'character-v1' })
      .select('id,title,room_name,status,started_at')
      .single();
    if (insertError || !stream) {
      console.error('[live-stream-create] stream insert failed', { code: insertError?.code || 'unknown' });
      return res.status(503).json({ error: 'Could not create the live room.' });
    }
    return res.status(201).json({ stream: { id: stream.id, title: stream.title, status: stream.status, startedAt: stream.started_at } });
  } catch (error) {
    console.error('[live-stream-create] request failed', { name: error?.name || 'Error' });
    return res.status(500).json({ error: 'Could not create the live room.' });
  }
});

app.post('/api/livekit/live/token', liveManageLimiter, async (req, res) => {
  if (!env.characterTransformsEnabled) return res.status(503).json({ error: 'Avatar and voice processing are not connected; no live-room token will be issued.' });
  if (!serviceClient) return res.status(503).json({ error: 'Supabase server credentials are not configured.' });
  if (!env.livekitUrl || !env.livekitApiKey || !env.livekitApiSecret) {
    return res.status(503).json({ error: 'LiveKit server credentials are not configured.' });
  }
  try {
    const { user } = await getSignedInUser(req);
    if (!user?.id) return res.status(401).json({ error: 'A signed-in Legend Chat session is required.' });
    const streamId = String(req.body?.streamId || '').trim();
    const role = String(req.body?.role || 'viewer');
    if (!uuidPattern.test(streamId)) return res.status(400).json({ error: 'streamId must be a valid room ID.' });
    if (!['host','viewer'].includes(role)) return res.status(400).json({ error: 'role must be host or viewer.' });

    const { data: stream, error: streamError } = await serviceClient
      .from('live_streams')
      .select('id,host_id,room_name,status')
      .eq('id', streamId)
      .maybeSingle();
    if (streamError) {
      console.error('[live-stream-token] stream lookup failed', { code: streamError.code || 'unknown' });
      return res.status(503).json({ error: 'Live-room authorization could not be checked.' });
    }
    if (!stream || stream.status !== 'live') return res.status(404).json({ error: 'This live room is not active.' });
    if (role === 'host' && stream.host_id !== user.id) return res.status(403).json({ error: 'Only the host can publish to this live room.' });

    const accessToken = new AccessToken(env.livekitApiKey, env.livekitApiSecret, { identity: user.id, ttl: '10m' });
    accessToken.addGrant({
      roomJoin: true,
      room: stream.room_name,
      canPublish: role === 'host',
      canSubscribe: true,
      canPublishData: true,
    });
    const jwt = await accessToken.toJwt();
    return res.json({ serverUrl: env.livekitUrl, roomName: stream.room_name, token: jwt, role, expiresIn: 600 });
  } catch (error) {
    console.error('[live-stream-token] token issuance failed', { name: error?.name || 'Error' });
    return res.status(500).json({ error: 'Could not issue a live-room token.' });
  }
});

app.post('/api/livekit/live/streams/:streamId/end', liveManageLimiter, async (req, res) => {
  if (!serviceClient) return res.status(503).json({ error: 'Supabase server credentials are not configured.' });
  try {
    const { user } = await getSignedInUser(req);
    if (!user?.id) return res.status(401).json({ error: 'A signed-in Legend Chat session is required.' });
    const streamId = String(req.params.streamId || '');
    if (!uuidPattern.test(streamId)) return res.status(400).json({ error: 'streamId must be a valid room ID.' });
    const { data, error } = await serviceClient
      .from('live_streams')
      .update({ status: 'ended', ended_at: new Date().toISOString() })
      .eq('id', streamId)
      .eq('host_id', user.id)
      .eq('status', 'live')
      .select('id,status,ended_at')
      .maybeSingle();
    if (error) {
      console.error('[live-stream-end] update failed', { code: error.code || 'unknown' });
      return res.status(503).json({ error: 'Could not end the live room.' });
    }
    if (!data) return res.status(404).json({ error: 'Active live room not found for this host.' });
    return res.json({ stream: data });
  } catch (error) {
    console.error('[live-stream-end] request failed', { name: error?.name || 'Error' });
    return res.status(500).json({ error: 'Could not end the live room.' });
  }
});

app.get('/api/gifts/catalog', giftLimiter, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!giftPaymentsEnabled()) return res.status(503).json({ error: 'Paystack card checkout is not configured.' });
  try {
    const { user } = await getSignedInUser(req);
    if (!user?.id) return res.status(401).json({ error: 'A signed-in Legend Chat session is required.' });
    const currency = String(req.query.currency || '').trim().toUpperCase();
    if (!/^[A-Z]{3}$/.test(currency)) return res.status(400).json({ error: 'Choose a valid three-letter currency.' });
    if (!env.paystackAllowedCurrencies.has(currency)) return res.status(400).json({ error: 'This currency is not enabled for the configured Paystack merchant account.' });
    const { data: prices, error: priceError } = await serviceClient
      .from('gift_prices').select('id,product_id,currency,amount_minor')
      .eq('currency', currency).eq('active', true);
    if (priceError) return res.status(503).json({ error: 'Gift prices could not be loaded.' });
    const productIds = [...new Set((prices || []).map(price => price.product_id))];
    const products = productIds.length
      ? await serviceClient.from('gift_products').select('id,slug,title').in('id', productIds).eq('active', true)
      : { data: [], error: null };
    if (products.error) return res.status(503).json({ error: 'Gift products could not be loaded.' });
    const byId = new Map((products.data || []).map(product => [product.id, product]));
    return res.json({ currency, gifts: (prices || []).filter(price => byId.has(price.product_id)).map(price => ({
      id: price.id,
      productId: price.product_id,
      slug: byId.get(price.product_id).slug,
      title: byId.get(price.product_id).title,
      currency: String(price.currency).trim(),
      amountMinor: String(price.amount_minor),
    })) });
  } catch (error) {
    console.error('[gift-catalog] request failed', { name: error?.name || 'Error' });
    return res.status(500).json({ error: 'Could not load gift products.' });
  }
});

app.post('/api/gifts/checkout', giftLimiter, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!giftPaymentsEnabled()) return res.status(503).json({ error: 'Paystack card checkout is not configured.' });
  const { user } = await getSignedInUser(req);
  if (!user?.id) return res.status(401).json({ error: 'A signed-in Legend Chat session is required.' });
  const streamId = String(req.body?.streamId || '').trim();
  const priceId = String(req.body?.priceId || '').trim();
  const quantity = Number(req.body?.quantity || 1);
  if (!uuidPattern.test(streamId) || !uuidPattern.test(priceId)) return res.status(400).json({ error: 'A valid live room and gift price are required.' });
  if (!Number.isInteger(quantity) || quantity < 1 || quantity > 100) return res.status(400).json({ error: 'Gift quantity must be between 1 and 100.' });
  if (!user.email || !user.email_confirmed_at) return res.status(400).json({ error: 'A verified account email is required for card checkout.' });

  let orderId = '';
  let reference = '';
  try {
    const { data: stream, error: streamError } = await serviceClient
      .from('live_streams').select('id,host_id,status').eq('id', streamId).maybeSingle();
    if (streamError) return res.status(503).json({ error: 'Live-room status could not be checked.' });
    if (!stream || stream.status !== 'live') return res.status(404).json({ error: 'This live room is not active.' });
    if (stream.host_id === user.id) return res.status(400).json({ error: 'You cannot send a paid gift to your own live room.' });

    const { data: price, error: priceError } = await serviceClient
      .from('gift_prices').select('id,product_id,currency,amount_minor')
      .eq('id', priceId).eq('active', true).maybeSingle();
    if (priceError) return res.status(503).json({ error: 'Gift price could not be checked.' });
    if (!price) return res.status(404).json({ error: 'This gift price is not available.' });
    const { data: product, error: productError } = await serviceClient
      .from('gift_products').select('id,slug,title,active').eq('id', price.product_id).eq('active', true).maybeSingle();
    if (productError) return res.status(503).json({ error: 'Gift product could not be checked.' });
    if (!product) return res.status(404).json({ error: 'This gift is not available.' });

    const currency = String(price.currency).trim().toUpperCase();
    if (!env.paystackAllowedCurrencies.has(currency)) return res.status(400).json({ error: 'This currency is not enabled for the configured Paystack merchant account.' });
    const unitAmount = BigInt(String(price.amount_minor));
    const amount = unitAmount * BigInt(quantity);
    if (amount <= 0n || amount > 9_223_372_036_854_775_807n) return res.status(400).json({ error: 'Gift total is outside the supported range.' });
    reference = `LCG-${randomUUID().replaceAll('-', '')}`;
    const { data: order, error: orderError } = await serviceClient
      .from('gift_orders')
      .insert({
        buyer_id: user.id,
        host_id: stream.host_id,
        stream_id: stream.id,
        product_id: product.id,
        price_id: price.id,
        quantity,
        currency,
        amount_minor: amount.toString(),
        payment_provider: 'paystack',
        payment_method: 'card',
        provider_reference: reference,
        status: 'pending',
      })
      .select('id')
      .single();
    if (orderError || !order) {
      console.error('[gift-checkout] order create failed', { code: orderError?.code || 'unknown' });
      return res.status(503).json({ error: 'Could not create the gift order.' });
    }
    orderId = order.id;

    const transaction = await paystackRequest('/transaction/initialize', {
      email: user.email,
      amount: amount.toString(),
      currency,
      reference,
      callback_url: env.paystackCallbackUrl,
      channels: ['card'],
      metadata: {
        gift_order_id: order.id,
        stream_id: stream.id,
        product_id: product.id,
        quantity,
      },
    });
    const authorizationUrl = new URL(transaction.authorization_url);
    if (authorizationUrl.protocol !== 'https:' || authorizationUrl.hostname !== 'checkout.paystack.com') {
      throw new Error('Paystack returned an unexpected hosted-checkout URL.');
    }
    return res.status(201).json({
      authorizationUrl: authorizationUrl.toString(),
      reference,
      currency,
      amountMinor: amount.toString(),
      paymentMethod: 'card',
    });
  } catch (error) {
    // Keep the order pending on timeouts/ambiguous provider responses; a later webhook or
    // reference verification can still safely settle it if Paystack created the transaction.
    console.error('[gift-checkout] Paystack initialization failed', { name: error?.name || 'Error', status: error?.statusCode || 0, orderCreated: Boolean(orderId) });
    return res.status(502).json({ error: 'Could not initialize Paystack card checkout. No gift credit has been issued.' });
  }
});

app.post('/api/gifts/verify', giftLimiter, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!giftPaymentsEnabled()) return res.status(503).json({ error: 'Paystack card checkout is not configured.' });
  const { user } = await getSignedInUser(req);
  if (!user?.id) return res.status(401).json({ error: 'A signed-in Legend Chat session is required.' });
  const reference = String(req.body?.reference || '').trim();
  if (!/^[A-Za-z0-9.=-]{10,80}$/.test(reference)) return res.status(400).json({ error: 'A valid payment reference is required.' });
  const { data: order, error } = await serviceClient.from('gift_orders')
    .select('id,provider_reference,status').eq('provider_reference', reference)
    .eq('buyer_id', user.id).eq('payment_provider', 'paystack').maybeSingle();
  if (error) return res.status(503).json({ error: 'Gift order could not be checked.' });
  if (!order) return res.status(404).json({ error: 'Gift order not found.' });
  try {
    const result = await finalizePaystackGift(reference);
    return res.json({ status: result.status, paid: result.paid, orderId: result.orderId || order.id });
  } catch (error) {
    console.error('[gift-verify] verification failed', { name: error?.name || 'Error' });
    return res.status(502).json({ error: 'Could not verify the Paystack payment yet.' });
  }
});

app.get('/api/gifts/paystack/callback', giftLimiter, async (req, res) => {
  res.set('Cache-Control', 'no-store');
  if (!giftPaymentsEnabled()) return res.status(503).type('text/plain').send('Gift checkout is not configured.');
  const reference = String(req.query.reference || '').trim();
  if (!/^[A-Za-z0-9.=-]{10,80}$/.test(reference)) return res.redirect(303, giftReturnUrl('failed'));
  try {
    const result = await finalizePaystackGift(reference);
    return res.redirect(303, giftReturnUrl(result.paid ? 'verified' : result.status === 'pending' ? 'pending' : 'failed'));
  } catch (error) {
    console.error('[gift-callback] verification failed', { name: error?.name || 'Error' });
    return res.redirect(303, giftReturnUrl('pending'));
  }
});

app.post('/api/payments/paystack/webhook', async (req, res) => {
  if (!giftPaymentsEnabled()) return res.sendStatus(503);
  if (!verifyPaystackWebhookSignature(req)) return res.sendStatus(401);
  const event = req.body;
  if (event?.event !== 'charge.success') return res.sendStatus(200);
  const reference = String(event?.data?.reference || '').trim();
  if (!/^[A-Za-z0-9.=-]{10,80}$/.test(reference)) return res.sendStatus(200);
  try {
    const result = await finalizePaystackGift(reference);
    if (result.found && !result.paid) return res.sendStatus(500);
    return res.sendStatus(200);
  } catch (error) {
    console.error('[paystack-webhook] event processing failed', { name: error?.name || 'Error' });
    return res.sendStatus(500);
  }
});

app.get('/', async (_req, res, next) => {
  try {
    const html = await readFile(path.join(root, 'index.html'), 'utf8');
    // The publishable/anon key is intentionally public. Never inject the service-role key here.
    const browserConfig = {
      apiBase: '/api',
      supabaseUrl: env.supabaseUrl || null,
      supabaseAnonKey: env.supabaseAnonKey || null,
    };
    if (env.authRedirectUrl) browserConfig.redirectUrl = env.authRedirectUrl;
    const serialized = JSON.stringify(browserConfig).replace(/</g, '\\u003c');
    const bootstrap = `<script>window.ORBIT_CONFIG=${serialized};</script>`;
    const document = html.replace(/<head([^>]*)>/i, match => `${match}\n${bootstrap}`);
    res.set('Cache-Control', 'no-store').type('html').send(document);
  } catch (error) { next(error); }
});
app.get('/country-codes.js', (_req, res) => res.sendFile(path.join(root, 'country-codes.js')));
app.get('/favicon.ico', (_req, res) => res.sendStatus(204));
app.use((_req, res) => res.status(404).type('text/plain').send('Not found'));
app.use((error, _req, res, _next) => {
  console.error('[server] request failed', { name: error?.name || 'Error' });
  res.status(500).json({ error: 'Unexpected server error.' });
});

app.listen(port, host, () => {
  console.log(`Legend Chat server listening on http://${host}:${port}`);
});
