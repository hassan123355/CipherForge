/* ============================ exports ============================ */
var SOURCES = {};

globalThis.CryptoLab = {
  toHex: toHex, fromHex: fromHex, utf8: utf8, fromUtf8: fromUtf8, bytesToBits: bytesToBits,
  caesar: caesar, playfair: playfair, hill: hill, des: des, aes: aes,
  rsaKeys: rsaKeys, rsaEncrypt: rsaEncrypt, rsaDecrypt: rsaDecrypt, rsaNumber: rsaNumber, rsaPickE: rsaPickE,
  SOURCES: SOURCES,
  sha256: sha256, sha512: sha512, sha1: sha1, md5: md5, isPrime: isPrime, desKeyBytes: desKeyBytes, aesKeyBytes: aesKeyBytes,
  /* raw single-block entry points, used by the known-answer tests */
  desRawBlock: function (ptHex, keyHex) {
    return toHex(desBlockBytes(fromHex(ptHex), fromHex(keyHex), false, null)).toUpperCase();
  },
  aesRawBlock: function (ptHex, keyHex) {
    var ks = aesExpand(fromHex(keyHex));
    return toHex(aesBlock(fromHex(ptHex), ks, false, null)).toUpperCase();
  },
  aesRawBlockDec: function (ctHex, keyHex) {
    var ks = aesExpand(fromHex(keyHex));
    return toHex(aesBlock(fromHex(ctHex), ks, true, null)).toUpperCase();
  },
  desRawBlockDec: function (ctHex, keyHex) {
    return toHex(desBlockBytes(fromHex(ctHex), fromHex(keyHex), true, null)).toUpperCase();
  }
};
