const BLOCK_LENGTH_64 = 32

const PRIME64_1: UInt64 = 0x9E3779B185EBCA87
const PRIME64_2: UInt64 = 0xC2B2AE3D27D4EB4F
const PRIME64_3: UInt64 = 0x165667B19E3779F9
const PRIME64_4: UInt64 = 0x85EBca77C2B2AE63
const PRIME64_5: UInt64 = 0x27D4EB2F165667C5

pub struct XxHash64 {
  mut acc1: UInt64
  mut acc2: UInt64
  mut acc3: UInt64
  mut acc4: UInt64
  mut total_len: UInt64
  seed: UInt64
}

pub fn XxHash64::init(seed: UInt64) -> XxHash64 {
  XxHash64::{
    acc1: seed + PRIME64_1 + PRIME64_2,
    acc2: seed + PRIME64_2,
    acc3: seed,
    acc4: seed - PRIME64_1,
    total_len: 0,
    seed: seed
  }
}

fn UInt64::rotate_left(x: UInt64, n: UInt64) -> UInt64 {
  let n = (n % 64).to_int()
  if n == 0 { x } else { (x << n) | (x >> (64 - n)) }
}

fn mix64_0(acc: UInt64, lane: UInt64) -> UInt64 {
  ((acc + lane * PRIME64_2).rotate_left(31)) * PRIME64_1
}

fn mix64_1(acc: UInt64, lane: UInt64) -> UInt64 {
  ((acc ^ mix64_0(0, lane))) * PRIME64_1 + PRIME64_4
}

fn mix64_8(acc: UInt64, byte: Byte) -> UInt64 {
  ((acc ^ (byte.to_uint64() * PRIME64_5)).rotate_left(11)) * PRIME64_1
}

fn mix64_32(acc: UInt64, lane: UInt) -> UInt64 {
  ((acc ^ (lane.to_uint64() * PRIME64_1)).rotate_left(23)) * PRIME64_2 + PRIME64_3
}

/// update the state with a block of data.
/// The data must be aligned to 32 bytes.
pub fn XxHash64::update(self: XxHash64, data: ArrayView[Byte]) -> XxHash64 raise Error {
  if data.length() % BLOCK_LENGTH_64 != 0 {
    raise InputNotAlignedTo32Bytes
  } else {
    for i in 0..<(data.length() / BLOCK_LENGTH_64) {
      let lane1 = @binaryPrimitives.readUI64Le(data[i * BLOCK_LENGTH_64:])
      let lane2 = @binaryPrimitives.readUI64Le(data[i * BLOCK_LENGTH_64 + 8:])
      let lane3 = @binaryPrimitives.readUI64Le(data[i * BLOCK_LENGTH_64 + 16:])
      let lane4 = @binaryPrimitives.readUI64Le(data[i * BLOCK_LENGTH_64 + 24:])

      self.acc1 = mix64_0(self.acc1, lane1)
      self.acc2 = mix64_0(self.acc2, lane2)
      self.acc3 = mix64_0(self.acc3, lane3)
      self.acc4 = mix64_0(self.acc4, lane4)
    }
    self.total_len += data.length().to_uint64()
    self
  }
}

/// finalize the hash computation with the remaining bytes.
/// The remaining bytes must be less than 32 bytes.
pub fn XxHash64::finalize(self: XxHash64, remaining: ArrayView[Byte]) -> UInt64 raise Error {
  if remaining.length() >= BLOCK_LENGTH_64 {
    raise RemainingBytesMustLessThanBlockLength
  }

  let mut acc = if self.total_len < BLOCK_LENGTH_64.to_uint64() {
    self.acc3 + PRIME64_5
  } else {
    let mut h = 
      self.acc1.rotate_left(1) +
      self.acc2.rotate_left(7) +
      self.acc3.rotate_left(12) +
      self.acc4.rotate_left(18)
    h = mix64_1(h, self.acc1)
    h = mix64_1(h, self.acc2)
    h = mix64_1(h, self.acc3)
    h = mix64_1(h, self.acc4)
    h
  }

  acc = acc + self.total_len + remaining.length().to_uint64()

  let mut i = 0
  while i + 8 <= remaining.length() {
    acc = (acc ^ mix64_0(0, @binaryPrimitives.readUI64Le(remaining[i:]))).rotate_left(27) * PRIME64_1 + PRIME64_4
    i += 8
  }
  if i + 4 <= remaining.length() {
    acc = mix64_32(acc, @binaryPrimitives.readUI32Le(remaining[i:]))
    i += 4
  }
  while i < remaining.length() {
    acc = mix64_8(acc, remaining[i])
    i += 1
  }

  // avalanche
  acc = acc ^ (acc >> 33)
  acc = acc * PRIME64_2
  acc = acc ^ (acc >> 29)
  acc = acc * PRIME64_3
  acc ^ (acc >> 32)
}

/// Compute the hash of the data with the given seed.
pub fn XxHash64::hash(data : ArrayView[Byte], seed : UInt64) -> UInt64 raise Error {
  let hasher = XxHash64::init(seed)
  let aligned_len = data.length() - (data.length() % BLOCK_LENGTH_64)
  hasher
  .update(data[0:aligned_len])
  .finalize(data[aligned_len:])
}