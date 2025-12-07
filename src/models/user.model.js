import mongoose from 'mongoose';
import bcrypt from 'bcryptjs';


const userSchema = new mongoose.Schema({
email: { type: String, required: true, unique: true, lowercase: true },
passwordHash: { type: String, required: true },
name: { type: String },
}, { timestamps: true });


userSchema.statics.createWithPassword = async function(email, password, name) {
const salt = await bcrypt.genSalt(10);
const passwordHash = await bcrypt.hash(password, salt);
return this.create({ email, passwordHash, name });
};


userSchema.methods.verifyPassword = function(password) {
return bcrypt.compare(password, this.passwordHash);
};


export default mongoose.model('User', userSchema);