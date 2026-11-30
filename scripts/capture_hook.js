// Adapted from freanocank/wechat-decrypt, MIT, Copyright (c) 2026 cocofeng.
// Never log keys. Only the private Python host receives structured messages.
const pbkdf = Module.findGlobalExportByName('CCKeyDerivationPBKDF');
if (!pbkdf) throw new Error('pbkdf_export_unavailable');
const seen = new Set();
Interceptor.attach(pbkdf, {
  onEnter(args) {
    this.raw = null;
    if (args[0].toInt32() === 2 && args[2].toInt32() === 32 &&
        args[4].toInt32() === 16 && args[5].toInt32() === 7 &&
        args[6].toInt32() === 256000 && args[8].toInt32() === 32) {
      this.raw = Array.from(new Uint8Array(args[1].readByteArray(32)))
        .map(b => b.toString(16).padStart(2, '0')).join('');
    }
  },
  onLeave(result) {
    if (result.toInt32() === 0 && this.raw && !seen.has(this.raw)) {
      seen.add(this.raw);
      send({type: 'raw-key', value: this.raw});
    }
  }
});
