import os
import asyncio
import random
from concurrent.futures import ThreadPoolExecutor

BLOCK_SIZE = 16

def gf_mul(a, b, poly):
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        carry = a & 0x80
        a <<= 1
        if carry:
            a ^= poly
        a &= 0xFF
        b >>= 1
    return result

def gf_inv(a, poly):
    if a == 0:
        return 0
    for i in range(1, 256):
        if gf_mul(a, i, poly) == 1:
            return i

MULT = 3

def frog_encrypt_block(block, key, poly):
    result = bytearray()
    for i, b in enumerate(block):
        x = b ^ key[i % len(key)]
        y = gf_mul(x, MULT, poly)
        result.append(y)
    return bytes(result)


def frog_decrypt_block(block, key, poly):
    result = bytearray()
    inv = gf_inv(MULT, poly)
    for i, b in enumerate(block):
        x = gf_mul(b, inv, poly)
        y = x ^ key[i % len(key)]
        result.append(y)
    return bytes(result)


def pad(data, mode):
    pad_len = BLOCK_SIZE - (len(data) % BLOCK_SIZE)

    if mode == "Zeros":
        return data + b"\x00" * pad_len

    if mode == "PKCS7":
        return data + bytes([pad_len]) * pad_len

    if mode == "ANSI_X9.23":
        return data + b"\x00" * (pad_len - 1) + bytes([pad_len])

    if mode == "ISO10126":
        return data + os.urandom(pad_len - 1) + bytes([pad_len])

    return data

def unpad(data, mode):
    if mode == "Zeros":
        return data.rstrip(b"\x00")

    pad_len = data[-1]
    return data[:-pad_len]

def process_blocks(data, key, poly, mode, iv, encrypt=True):
    blocks = [data[i:i+BLOCK_SIZE] for i in range(0, len(data), BLOCK_SIZE)]
    result = []
    prev = iv

    for counter, block in enumerate(blocks):

        if mode == "ECB":
            processed = frog_encrypt_block(block, key, poly)

        elif mode == "CBC":
            if encrypt:
                block = bytes(a ^ b for a, b in zip(block, prev))
                processed = frog_encrypt_block(block, key, poly)
                prev = processed
            else:
                temp = frog_decrypt_block(block, key, poly)
                processed = bytes(a ^ b for a, b in zip(temp, prev))
                prev = block

        elif mode == "CFB":
            stream = frog_encrypt_block(prev, key, poly)
            processed = bytes(a ^ b for a, b in zip(block, stream))
            prev = processed if encrypt else block

        elif mode == "OFB":
            prev = frog_encrypt_block(prev, key, poly)
            processed = bytes(a ^ b for a, b in zip(block, prev))

        elif mode == "CTR":
            counter_block = (int.from_bytes(iv, "big") + counter).to_bytes(BLOCK_SIZE, "big")
            stream = frog_encrypt_block(counter_block, key, poly)
            processed = bytes(a ^ b for a, b in zip(block, stream))

        elif mode == "PCBC":
            if encrypt:
                mixed = bytes(a ^ b for a, b in zip(block, prev))
                processed = frog_encrypt_block(mixed, key, poly)
                prev = bytes(a ^ b for a, b in zip(block, processed))
            else:
                temp = frog_decrypt_block(block, key, poly)
                processed = bytes(a ^ b for a, b in zip(temp, prev))
                prev = bytes(a ^ b for a, b in zip(processed, block))

        elif mode == "RandomDelta":
            delta = random.randbytes(BLOCK_SIZE)
            stream = frog_encrypt_block(delta, key, poly)
            processed = bytes(a ^ b for a, b in zip(block, stream))

        result.append(processed)

    return b"".join(result)

executor = ThreadPoolExecutor()

async def process_file(input_path, output_path, key,
                       poly=0x11B,
                       mode="CBC",
                       padding="PKCS7",
                       encrypt=True):

    loop = asyncio.get_running_loop()

    with open(input_path, "rb") as f:
        data = await loop.run_in_executor(None, f.read)

    if encrypt:
        data = pad(data, padding)
        iv = os.urandom(BLOCK_SIZE)

        result = await loop.run_in_executor(
            None,
            process_blocks,
            data, key, poly, mode, iv, True
        )

        # сохраняем IV + шифротекст
        with open(output_path, "wb") as f:
            await loop.run_in_executor(None, f.write, iv + result)

    else:
        # читаем IV из начала файла
        iv = data[:BLOCK_SIZE]
        ciphertext = data[BLOCK_SIZE:]

        result = await loop.run_in_executor(
            None,
            process_blocks,
            ciphertext, key, poly, mode, iv, False
        )

        result = unpad(result, padding)

        with open(output_path, "wb") as f:
            await loop.run_in_executor(None, f.write, result)

    print("Готово:", output_path)

async def main():
    key = b"my_secret_key"

    await process_file("input.bin", "encrypted1.bin",
                           key, poly=0x11B,
                           mode="CBC",
                           padding="PKCS7",
                           encrypt=True)

    await process_file("encrypted1.bin", "decrypted1.bin",
                           key, poly=0x11B,
                           mode="CBC",
                           padding="PKCS7",
                           encrypt=False)

if __name__ == "__main__":
        asyncio.run(main())