const BLOCK_LENGTH = 16

const PRIME32_1: UInt = 0x9E3779B1
const PRIME32_2: UInt = 0x85EBCA77
const PRIME32_3: UInt = 0xC2B2AE3D
const PRIME32_4: UInt = 0x27D4EB2F
const PRIME32_5: UInt = 0x165667B1

pub struct XxHash32 {
  mut acc1: UInt
  mut acc2: UInt
  mut acc3: UInt
  mut acc4: UInt
  mut total_len: UInt64
  seed: UInt
}

pub fn XxHash32::init(seed : UInt) -> XxHash32 {
  XxHash32::{
    acc1: seed + PRIME32_1 + PRIME32_2,
    acc2: seed + PRIME32_2,
    acc3: seed + 0,
    acc4: seed - PRIME32_1,
    total_len: 0,
    seed: seed
  }
}

fn UInt::rotate_left(x: UInt, n: UInt) -> UInt {
  let n = (n % 32).reinterpret_as_int()
  if n == 0 {
    x
  } else {
    (x << n) | (x >> (32 - n))
  }
}

fn mix32_0(acc: UInt, lane: UInt) -> UInt {
  ((acc + (lane * PRIME32_2)).rotate_left(13)) * PRIME32_1
}

fn mix32_8(acc: UInt, byte: Byte) -> UInt {
  ((acc + byte.to_uint() * PRIME32_5).rotate_left(11)) * PRIME32_1
}

fn mix32_32(acc: UInt, lane: UInt) -> UInt {
  ((acc + lane * PRIME32_3).rotate_left(17)) * PRIME32_4
}

/// update the state with a block of data.
/// The data must be aligned to 16 bytes.
pub fn XxHash32::update(self : XxHash32, data : ArrayView[Byte]) -> XxHash32 raise Error {
  if (data.length() % BLOCK_LENGTH) != 0 {
    raise InputNotAlignedTo16Bytes
  } else {
    for i in 0..<(data.length() / BLOCK_LENGTH) {
      let lane1 = @binaryPrimitives.readUI32Le(data[i * BLOCK_LENGTH:])
      let lane2 = @binaryPrimitives.readUI32Le(data[i * BLOCK_LENGTH + 4:])
      let lane3 = @binaryPrimitives.readUI32Le(data[i * BLOCK_LENGTH + 8:])
      let lane4 = @binaryPrimitives.readUI32Le(data[i * BLOCK_LENGTH + 12:])

      self.acc1 = mix32_0(self.acc1, lane1)
      self.acc2 = mix32_0(self.acc2, lane2)
      self.acc3 = mix32_0(self.acc3, lane3)
      self.acc4 = mix32_0(self.acc4, lane4)
    }
    self.total_len = self.total_len + data.length().to_uint64()
    self
  }
}

/// finalize the hash computation with the remaining bytes.
/// The remaining bytes must be less than 16 bytes.
pub fn XxHash32::finalize(self : XxHash32, remaining : ArrayView[Byte]) -> UInt raise Error {
  if remaining.length() >= 16 {
    raise RemainingBytesMustLessThanBlockLength
  }

  let mut acc = if self.total_len < BLOCK_LENGTH.to_uint64() {
    self.acc3 + PRIME32_5
  } else {
    (self.acc1.rotate_left(1)) +
    (self.acc2.rotate_left(7)) +
    (self.acc3.rotate_left(12)) +
    (self.acc4.rotate_left(18))
  }

  acc = acc + self.total_len.to_uint() + remaining.length().reinterpret_as_uint()

  acc = match remaining.length() {
    0  => acc
    1  => mix32_8(acc, remaining[0])
    2  => mix32_8(mix32_8(acc, remaining[0]), remaining[1])
    3  => mix32_8(mix32_8(mix32_8(acc, remaining[0]), remaining[1]), remaining[2])
    4  => mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:]))
    5  => mix32_8(mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:])), remaining[4])
    6  => mix32_8(mix32_8(mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:])), remaining[4]), remaining[5])
    7  => mix32_8(mix32_8(mix32_8(mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:])), remaining[4]), remaining[5]), remaining[6])
    8  => mix32_32(mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:])), @binaryPrimitives.readUI32Le(remaining[4:]))
    9  => mix32_8(mix32_32(mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:])), @binaryPrimitives.readUI32Le(remaining[4:])), remaining[8])
    10 => mix32_8(mix32_8(mix32_32(mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:])), @binaryPrimitives.readUI32Le(remaining[4:])), remaining[8]), remaining[9])
    11 => mix32_8(mix32_8(mix32_8(mix32_32(mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:])), @binaryPrimitives.readUI32Le(remaining[4:])), remaining[8]), remaining[9]), remaining[10])
    12 => mix32_32(mix32_32(mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:])), @binaryPrimitives.readUI32Le(remaining[4:])), @binaryPrimitives.readUI32Le(remaining[8:]))
    13 => mix32_8(mix32_32(mix32_32(mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:])), @binaryPrimitives.readUI32Le(remaining[4:])), @binaryPrimitives.readUI32Le(remaining[8:])), remaining[12])
    14 => mix32_8(mix32_8(mix32_32(mix32_32(mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:])), @binaryPrimitives.readUI32Le(remaining[4:])), @binaryPrimitives.readUI32Le(remaining[8:])), remaining[12]), remaining[13])
    15 => mix32_8(mix32_8(mix32_8(mix32_32(mix32_32(mix32_32(acc, @binaryPrimitives.readUI32Le(remaining[0:])), @binaryPrimitives.readUI32Le(remaining[4:])), @binaryPrimitives.readUI32Le(remaining[8:])), remaining[12]), remaining[13]), remaining[14])
    _ => acc
  }

  // avalanche
  acc = acc ^ (acc >> 15)
  acc = acc * PRIME32_2
  acc = acc ^ (acc >> 13)
  acc = acc * PRIME32_3
  acc ^ (acc >> 16)

}

/// Compute the hash of the data with the given seed.
pub fn XxHash32::hash(data : ArrayView[Byte], seed : UInt) -> UInt raise Error {
  let hasher = XxHash32::init(seed)
  let aligned_len = data.length() - (data.length() % BLOCK_LENGTH)
  hasher
  .update(data[0:aligned_len])
  .finalize(data[aligned_len:])
}