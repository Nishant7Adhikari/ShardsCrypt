"""
k-of-m erasure coding on top of encrypted chunks using zfec
and AES-256-GCM.
"""

import struct
import zfec

# Standard chunk size for streaming: 1MB chunk fits easily in L3 cache and uses tiny RAM
CHUNK_SIZE = 1024 * 1024


def encode_chunk(chunk_bytes: bytes, aesgcm, base_nonce: bytes, counter: int, encoder: zfec.Encoder, k: int, m: int):
    """
    Encrypts a chunk with AES-256-GCM using (base_nonce + counter),
    pads ciphertext to a multiple of k bytes, splits into k blocks,
    and returns m fragment payloads: each formatted as [4-byte len][2-byte pad_len][payload].
    """
    nonce = base_nonce + struct.pack(">I", counter)
    ct = aesgcm.encrypt(nonce, chunk_bytes, None)

    pad_len = (-len(ct)) % k
    padded = ct + b"\x00" * pad_len
    block_len = len(padded) // k
    blocks = [padded[i * block_len:(i + 1) * block_len] for i in range(k)]

    frags = encoder.encode(blocks)
    results = []
    for f in frags:
        fb = bytes(f)
        # 4 bytes fragment length, 2 bytes padding length
        results.append(struct.pack(">IH", len(fb), pad_len) + fb)
    return results


def decode_chunk(shard_streams, indexes, decoder: zfec.Decoder, aesgcm, base_nonce: bytes, counter: int):
    """
    Reads one chunk from each shard stream, reconstructs ciphertext,
    authenticates and decrypts via AES-GCM.
    Returns decrypted chunk bytes, or None if EOF reached.
    """
    hdr0 = shard_streams[0].read(6)
    if not hdr0:
        return None
    flen0, pad_len = struct.unpack(">IH", hdr0)
    blocks = [shard_streams[0].read(flen0)]

    for stream in shard_streams[1:]:
        hdr = stream.read(6)
        if not hdr:
            raise ValueError("Premature end of shard data during decode")
        flen, _ = struct.unpack(">IH", hdr)
        blocks.append(stream.read(flen))

    restored = decoder.decode(blocks, indexes)
    padded = b"".join(bytes(b) for b in restored)
    ct = padded[:len(padded) - pad_len] if pad_len > 0 else padded

    nonce = base_nonce + struct.pack(">I", counter)
    return aesgcm.decrypt(nonce, ct, None)


def repair_chunk(shard_streams, present_indexes, missing_indexes, decoder: zfec.Decoder, encoder: zfec.Encoder):
    """
    Reads one chunk from each available shard, reconstructs the underlying blocks,
    re-encodes to produce all missing fragments.
    Returns dict {missing_idx: chunk_bytes}, or None if EOF.
    """
    hdr0 = shard_streams[0].read(6)
    if not hdr0:
        return None
    flen0, pad_len = struct.unpack(">IH", hdr0)
    blocks = [shard_streams[0].read(flen0)]

    for stream in shard_streams[1:]:
        hdr = stream.read(6)
        if not hdr:
            raise ValueError("Premature end of shard stream during repair")
        flen, _ = struct.unpack(">IH", hdr)
        blocks.append(stream.read(flen))

    restored_k = decoder.decode(blocks, present_indexes)
    all_frags = encoder.encode([bytes(b) for b in restored_k])

    repaired = {}
    for idx in missing_indexes:
        fb = bytes(all_frags[idx])
        repaired[idx] = struct.pack(">IH", len(fb), pad_len) + fb
    return repaired
