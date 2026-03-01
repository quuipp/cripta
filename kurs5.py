import asyncio
import os

def rc4(data: bytes, key: bytes) -> bytes:
    S = list(range(256))
    j = 0
    key_length = len(key)

    # KSA
    for i in range(256):
        j = (j + S[i] + key[i % key_length]) % 256
        S[i], S[j] = S[j], S[i]

    # PRGA
    i = 0
    j = 0
    result = bytearray()

    for byte in data:
        i = (i + 1) % 256
        j = (j + S[i]) % 256
        S[i], S[j] = S[j], S[i]
        k = S[(S[i] + S[j]) % 256]
        result.append(byte ^ k)

    return bytes(result)

async def process_file(input_path: str, output_path: str, key: str):

    if not os.path.exists(input_path):
        print(f"Ошибка: файл '{input_path}' не найден.")
        return

    loop = asyncio.get_running_loop()

    with open(input_path, "rb") as f:
        data = await loop.run_in_executor(None, f.read)

    result = rc4(data, key.encode())

    with open(output_path, "wb") as f:
        await loop.run_in_executor(None, f.write, result)

    print("Готово:", output_path)

async def main():
    key = "secret_key"

    await process_file("input.txt", "encrypted.bin", key)
    await process_file("encrypted.bin", "decrypted.txt", key)


if __name__ == "__main__":
    asyncio.run(main())