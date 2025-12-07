import * as authService from "../services/auth.service.js";
import { sha256 } from "../utils/hash.js";

const COOKIE_NAME = process.env.COOKIE_NAME || "rt";
const COOKIE_OPTIONS = {
  httpOnly: true,
  secure: process.env.NODE_ENV === "production",
  sameSite: "lax",
  domain: process.env.COOKIE_DOMAIN || undefined,
  path: "/auth/refresh", // restrict where the cookie is sent
};

export async function register(req, res) {
  try {
    const { email, password, name } = req.body;
    const user = await authService.register({ email, password, name });
    res.status(201).json({ id: user._id, email: user.email });
  } catch (err) {
    res.status(400).json({ error: err.message });
  }
}
export async function login(req, res) {
  try {
    const { email, password } = req.body;
    const deviceId =
      req.body.deviceId || req.headers["x-device-id"] || require("uuid").v4();
    const ip = req.ip;
    const userAgent = req.get("User-Agent");

    const { user, accessToken, refreshToken, sessionId } =
      await authService.login({ email, password, deviceId, ip, userAgent });

    // set refresh token cookie
    res.cookie(COOKIE_NAME, refreshToken, {
      ...COOKIE_OPTIONS,
      maxAge: parseRefreshExpToMs(process.env.REFRESH_TOKEN_EXP || "7d"),
    });

    res.json({
      accessToken,
      sessionId,
      user: { id: user._id, email: user.email },
    });
  } catch (err) {
    res.status(401).json({ error: err.message });
  }
}

export async function refresh(req, res) {
  try {
    const cookieToken = req.cookies[COOKIE_NAME];
    if (!cookieToken)
      return res.status(401).json({ error: "No refresh token" });

    const deviceId = req.body.deviceId || req.headers["x-device-id"];
    if (!deviceId) return res.status(400).json({ error: "deviceId required" });

    const ip = req.ip;
    const userAgent = req.get("User-Agent");

    const { accessToken, refreshToken } = await authService.rotateRefresh({
      refreshToken: cookieToken,
      deviceId,
      ip,
      userAgent,
    });

    // rotate cookie
    res.cookie(COOKIE_NAME, refreshToken, {
      ...COOKIE_OPTIONS,
      maxAge: parseRefreshExpToMs(process.env.REFRESH_TOKEN_EXP || "7d"),
    });

    res.json({ accessToken });
  } catch (err) {
    res.status(401).json({ error: err.message });
  }
}

export async function logout(req, res) {
  try {
    const cookieToken = req.cookies[COOKIE_NAME];
    if (cookieToken) {
      // delete cookie on client
      res.clearCookie(COOKIE_NAME, { path: "/auth/refresh" });

      await authService.logoutBySession(req.sessionId);
      res.json({ message: "Logout successful" });
    } else {
      res.json({ message: "Logout successful" });
    }
  } catch (err) {
    res.status(401).json({ error: err.message });
  }
}
