from Crypto.Cipher import AES
import binascii
import os

# --- 1. 와이어샤크에서 추출한 키 ---
real_key_hex = "4133dab23c0c47af9bbdf20ba460a13aa4c3b4a99309674fd59767a66c3cf0b2"
key = binascii.unhexlify(real_key_hex)


# --- 2. 암호화된 파일 경로 설정 ---
encrypted_file_path = "test.txt.ryk"
decrypted_file_path = "test.txt"


# --- 3. 파일 복호화 로직 ---
try:
    with open(encrypted_file_path, 'rb') as f:
        nonce = f.read(12)
        ciphertext_and_tag = f.read()
        ciphertext = ciphertext_and_tag[:-16]
        tag = ciphertext_and_tag[-16:]

    cipher = AES.new(key, AES.MODE_GCM, nonce=nonce)
    decrypted_data = cipher.decrypt_and_verify(ciphertext, tag)

    with open(decrypted_file_path, 'wb') as f:
        f.write(decrypted_data)
        
    print("복호화 성공")
    print(f"복호화된 파일이 '{decrypted_file_path}'에 저장되었습니다.")

except FileNotFoundError:
    print(f"오류: '{encrypted_file_path}' 파일을 찾을 수 없습니다.")
except ValueError:
    print("복호화 실패: 키가 올바르지 않거나 파일이 손상되었습니다.")
except Exception as e:
    print(f"예상치 못한 오류가 발생했습니다: {e}")