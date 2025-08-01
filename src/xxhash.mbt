pub suberror InputNotAlignedTo16Bytes
pub suberror InputNotAlignedTo32Bytes
pub suberror RemainingBytesMustLessThanBlockLength

const PRIME32: UInt = 0x9E3779B1
const PRIME64: UInt64 = 0x9E3779B185EBCA8D

fn genTestBuffer1() -> Array[Byte] {
  let mut bytegen : UInt64 = PRIME32.to_uint64()
  Array::makei(2367, _ => {
    let b = (bytegen >> 56).to_byte()
    bytegen = bytegen * PRIME64
    b
  })
}

fn genTestBuffer2() -> Array[Byte] {
  Array::makei(100, i => i.to_byte())
}

test "xxhash32" {
  let test_buffer1 = genTestBuffer1()
  let test_buffer2 = genTestBuffer2()
  assert_eq(XxHash32::hash([], 0), 0x02CC5D05)
  assert_eq(XxHash32::hash([], PRIME32), 0x36B78AE7)
  assert_eq(XxHash32::hash(test_buffer1[0:1], 0), 0xCF65B03E)
  assert_eq(XxHash32::hash(test_buffer1[0:1], PRIME32), 0xB4545AA4)
  assert_eq(XxHash32::hash(test_buffer1[0:14], 0), 0x1208E7E2)
  assert_eq(XxHash32::hash(test_buffer1[0:14], PRIME32), 0x6AF1D1FE)
  assert_eq(XxHash32::hash(test_buffer1[0:222], 0), 0x5BD11DBD)
  assert_eq(XxHash32::hash(test_buffer1[0:222], PRIME32), 0x58803C5F)

  assert_eq(XxHash32::hash([42], 0), 0xE0FE705F)
  assert_eq(XxHash32::hash(['H', 'e', 'l', 'l', 'o', ',', ' ', 'w', 'o', 'r', 'l', 'd', '!', 0x00], 0), 0x9E5E7E93)
  assert_eq(XxHash32::hash(test_buffer2, 0), 0x7F89BA44)
  assert_eq(XxHash32::hash([], 0x42C91977), 0xD6BF8459)
  assert_eq(XxHash32::hash(test_buffer2, 0x42C91977), 0x6D2F6C17)
}

test "xxhash64" {
  let test_buffer1 = genTestBuffer1()
  let test_buffer2 = genTestBuffer2()
  assert_eq(XxHash64::hash([], 0), 0xEF46DB3751D8E999)
  assert_eq(XxHash64::hash([], PRIME32.to_uint64()), 0xAC75FDA2929B17EF)
  assert_eq(XxHash64::hash(test_buffer1[0:1], 0), 0xE934A84ADB052768)
  assert_eq(XxHash64::hash(test_buffer1[0:1], PRIME32.to_uint64()), 0x5014607643A9B4C3)
  assert_eq(XxHash64::hash(test_buffer1[0:4], 0), 0x9136A0DCA57457EE)
  assert_eq(XxHash64::hash(test_buffer1[0:14], 0), 0x8282DCC4994E35C8)
  assert_eq(XxHash64::hash(test_buffer1[0:14], PRIME32.to_uint64()), 0xC3BD6BF63DEB6DF0);
  assert_eq(XxHash64::hash(test_buffer1[0:222], 0), 0xB641AE8CB691C174);
  assert_eq(XxHash64::hash(test_buffer1[0:222], PRIME32.to_uint64()), 0x20CB8AB7AE10C14A);

  assert_eq(XxHash64::hash([42], 0), 0x0A9EDECEBEB03AE4)
  assert_eq(XxHash64::hash(['H', 'e', 'l', 'l', 'o', ',', ' ', 'w', 'o', 'r', 'l', 'd', '!', 0x00], 0), 0x7B06C531EA43E89F)
  assert_eq(XxHash64::hash(test_buffer2, 0), 0x6AC1E58032166597)
  assert_eq(XxHash64::hash([], 0xAE0543311B702D91), 0x4B6A04FCDF7A4672)
  assert_eq(XxHash64::hash(test_buffer2, 0xAE0543311B702D91), 0x567E355E0682E1F1)
}