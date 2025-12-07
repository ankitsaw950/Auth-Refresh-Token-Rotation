import User from '../models/user.model.js';
import Session from '../models/session.model.js';
import { generateAccessToken, generateRefreshToken, verifyRefreshToken } from './token.service.js';
import { sha256 } from '../utils/hash.js';
import { getRedis } from '../config/redis.js';


export async function register({ email, password, name }) {
const user = await User.createWithPassword(email, password, name);
return user;
}

export async function login({ email, password, deviceId, ip, userAgent }) {


// store session
const refreshHash = sha256(refreshToken);
const expiresAt = new Date(Date.now() + parseRefreshExpToMs(process.env.REFRESH_TOKEN_EXP || '7d'));


const session = await Session.create({
user: user._id,
deviceId,
refreshTokenHash: refreshHash,
userAgent,
ip,
expiresAt,
});


return { user, accessToken, accessJti, refreshToken, refreshJti, sessionId: session._id };
}


function parseRefreshExpToMs(exp) {
// supports formats like '7d', '30m', '15m'
const num = parseInt(exp.slice(0, -1), 10);
const unit = exp.slice(-1);
if (unit === 'd') return num * 24 * 60 * 60 * 1000;
if (unit === 'h') return num * 60 * 60 * 1000;
if (unit === 'm') return num * 60 * 1000;
return num * 1000;
}


export async function rotateRefresh({ refreshToken, deviceId, ip, userAgent }) {
// verify signature
const payload = verifyRefreshToken(refreshToken);
const uid = payload.sub;


// find session by deviceId & user
const session = await Session.findOne({ user: uid, deviceId });
if (!session) throw new Error('Session not found');


const incomingHash = sha256(refreshToken);
if (incomingHash !== session.refreshTokenHash) {
// Possible token theft — revoke session and all tokens
await session.deleteOne();
// optional: add to Redis blacklist any access token jtis for this user
throw new Error('Refresh token reuse detected — session revoked');
}


// valid, issue new pair and update session (rotation)
const { token: newAccess, jti: newAccessJti } = generateAccessToken({ sub: uid });
const { token: newRefresh, jti: newRefreshJti } = generateRefreshToken({ sub: uid });


session.refreshTokenHash = sha256(newRefresh);
session.lastUsedAt = new Date();
session.ip = ip || session.ip;
session.userAgent = userAgent || session.userAgent;
session.expiresAt = new Date(Date.now() + parseRefreshExpToMs(process.env.REFRESH_TOKEN_EXP || '7d'));
await session.save();


return { accessToken: newAccess, accessJti: newAccessJti, refreshToken: newRefresh, refreshJti: newRefreshJti };
}


export async function logoutBySession(sessionId) {
const session = await Session.findById(sessionId);
if (!session) return false;
await session.deleteOne();
return true;
}


export async function listSessionsForUser(userId) {
return Session.find({ user: userId }).select('-refreshTokenHash').lean();
}