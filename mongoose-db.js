const mongoose = require('mongoose');
const { hashPassword, validPassword } = require('./passwords');

const Todo = mongoose.model('Todo', new mongoose.Schema({
  content: Buffer,
  updated_at: Date
}));

const User = mongoose.model('User', new mongoose.Schema({
  username: String,
  password: String
}));

async function connectMongo() {
  const services = Object.values(JSON.parse(process.env.VCAP_SERVICES || '{}')).flat();
  const cloudUri = services.find((service) => service.name === 'goof-mongo')?.credentials?.uri;
  const uri = process.env.MONGODB_URI || process.env.MONGOLAB_URI || cloudUri ||
    'mongodb://127.0.0.1/express-todo';
  await mongoose.connect(uri, { serverSelectionTimeoutMS: 5000 });

  const password = process.env.ADMIN_PASSWORD;
  if (password !== undefined) {
    if (!validPassword(password) || password.length < 12 || password === 'SuperSecretPassword') {
      throw new Error('Invalid admin password');
    }
    const username = process.env.ADMIN_USERNAME || 'admin@snyk.io';
    const hashed = await hashPassword(password);
    await User.updateOne({ username }, { $setOnInsert: { password: hashed } }, { upsert: true });
    await User.updateOne({ username, password: 'SuperSecretPassword' }, { $set: { password: hashed } });
  }
}

module.exports = { connectMongo, Todo, User };
