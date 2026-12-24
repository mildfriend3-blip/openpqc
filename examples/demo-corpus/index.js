const crypto = require("crypto");

function legacyChecksum(input) {
  return crypto.createHash("md5").update(input).digest("hex");
}

function genRsa() {
  return crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
}
