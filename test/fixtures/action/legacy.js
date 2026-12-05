const crypto = require("node:crypto");
const keys = crypto.generateKeyPairSync("rsa", { modulusLength: 2048 });
module.exports = crypto.publicEncrypt(keys.publicKey, Buffer.from("x"));
