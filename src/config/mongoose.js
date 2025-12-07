import mongoose from 'mongoose';


export async function connectMongo(uri) {
await mongoose.connect(uri, {
useNewUrlParser: true,
useUnifiedTopology: true,
});
console.log('✅ MongoDB connected');
}