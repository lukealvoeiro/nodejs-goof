var mongoose = require('mongoose');
var cfenv = require("cfenv");
var Schema = mongoose.Schema;

var Todo = new Schema({
  content: Buffer,
  updated_at: Date,
});

mongoose.model('Todo', Todo);

var User = new Schema({
  username: String,
  password: String,
});

mongoose.model('User', User);

// CloudFoundry env vars
var mongoCFUri = cfenv.getAppEnv().getServiceURL('goof-mongo');
console.log(JSON.stringify(cfenv.getAppEnv()));

// Default Mongo URI is local
const DOCKER = process.env.DOCKER
if (DOCKER === '1') {
  var mongoUri = 'mongodb://goof-mongo/express-todo';
} else {
  var mongoUri = 'mongodb://localhost/express-todo';
}


// CloudFoundry Mongo URI
if (mongoCFUri) {
  mongoUri = mongoCFUri;
} else if (process.env.MONGOLAB_URI) {
  // Generic (plus Heroku) env var support
  mongoUri = process.env.MONGOLAB_URI;
} else if (process.env.MONGODB_URI) {
  // Generic (plus Heroku) env var support
  mongoUri = process.env.MONGODB_URI;
}

console.log("Using Mongo URI " + mongoUri);

mongoose.connect(mongoUri);

User = mongoose.model('User');
// The admin password comes from the environment so none ships in the source.
// When it is set it is applied on every start, which also replaces a password
// seeded by an older version.
var adminPassword = process.env.ADMIN_PASSWORD;
if (!adminPassword) {
  console.log('ADMIN_PASSWORD is not set; not creating or updating the admin user');
} else {
  User.find({ username: 'admin@snyk.io' }).exec(function (err, users) {
    if (err) {
      return console.log('error looking up admin user');
    }
    var admin = users.length > 0 ? users[0] : new User({ username: 'admin@snyk.io' });
    admin.password = adminPassword;
    admin.save(function (err) {
      if (err) {
        console.log('error saving admin user');
      }
    });
  });
}