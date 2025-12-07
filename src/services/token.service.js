import jwt from 'jsonwebtoken';
import { v4 as uuidv4 } from 'uuid';


const ACCESS_EXP = process.env.ACCESS_TOKEN_EXP || '15m';
const REFRESH_EXP = process.env.REFRESH_TOKEN_EXP || '7d';


export function generateAccessToken(payload) {
const jti = uuidv4();
const token = jwt.sign({ ...payload }, process.env.JWT_ACCESS_SECRET, {
expiresIn: ACCESS_EXP,
jwtid: jti,
});
return { token, jti };
}


export function verifyAccessToken(token) {
return jwt.verify(token, process.env.JWT_ACCESS_SECRET);
}


export function generateRefreshToken(payload) {
const jti = uuidv4();
const token = jwt.sign({ ...payload }, process.env.JWT_REFRESH_SECRET, {
expiresIn: REFRESH_EXP,
jwtid: jti,
});
return { token, jti };
}


export function verifyRefreshToken(token) {
return jwt.verify(token, process.env.JWT_REFRESH_SECRET);
}