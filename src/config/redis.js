import { createClient } from 'redis';


let client;


export async function connectRedis(url) {
client = createClient({ url });
client.on('error', (err) => console.error('Redis Client Error', err));
await client.connect();
console.log('✅ Redis connected');
return client;
}


export function getRedis() {
if (!client) throw new Error('Redis client not initialized');
return client;
}