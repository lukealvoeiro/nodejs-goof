const yauzl = require('yauzl');

const importLimit = 1024 * 1024;

async function readImport(buffer) {
  if (buffer.length > importLimit) throw new Error('Import exceeds size limit');
  if (!buffer.subarray(0, 2).equals(Buffer.from('PK'))) return buffer.toString('utf8');
  const zip = await yauzl.fromBufferPromise(buffer, { strictFileNames: true });
  try {
    if (zip.entryCount > 100) throw new Error('Too many ZIP entries');
    for await (const entry of zip.eachEntry()) {
      if (entry.fileName !== 'backup.txt') continue;
      if (entry.uncompressedSize > importLimit) throw new Error('Backup exceeds size limit');
      const stream = await zip.openReadStreamPromise(entry);
      const chunks = [];
      let length = 0;
      for await (const chunk of stream) {
        length += chunk.length;
        if (length > importLimit) throw new Error('Backup exceeds size limit');
        chunks.push(chunk);
      }
      return Buffer.concat(chunks).toString('utf8');
    }
    throw new Error('ZIP is missing backup.txt');
  } finally {
    zip.close();
  }
}

module.exports = { importLimit, readImport };
