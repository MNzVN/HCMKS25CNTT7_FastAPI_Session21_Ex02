from datetime import datetime, timedelta, timezone
import jwt
from jwt.exceptions import ExpiredSignatureError, InvalidTokenError

SECRET_KEY = "my_super_secret_key_rikkei"
ALGORITHM = "HS256"


def create_access_token(data: dict, expires_minutes: int) -> str:

    to_encode = data.copy()

    expire = datetime.now(timezone.utc) + timedelta(minutes=expires_minutes)
    to_encode.update({"exp": expire})

    encoded_jwt = jwt.encode(to_encode, SECRET_KEY, algorithm=ALGORITHM)
    return encoded_jwt


def decode_access_token(token: str) -> dict:
    try:
        payload = jwt.decode(token, SECRET_KEY, algorithms=[ALGORITHM])
        return payload
    except ExpiredSignatureError:
        raise ValueError("Token đã hết hạn sử dụng.")
    except InvalidTokenError:
        raise ValueError("Token không hợp lệ hoặc chữ ký sai.")


if __name__ == "__main__":
    token = create_access_token(
        data={
            "sub": "student01@gmail.com",
            "user_id": 1,
            "role": "student",
        },
        expires_minutes=30,
    )

    print("Token được tạo:")
    print(token)
    print("\nKết quả giải mã:")
    print(decode_access_token(token))

"""1. Ba phần của JWT là gì?

Header: Chứa thông tin về loại token (thường là JWT) và thuật toán băm/ký được sử dụng (ví dụ: HS256).

Payload: Chứa các dữ liệu, thông tin định danh (claims) như sub, user_id, role, exp.

Signature: Chữ ký số được tạo ra bằng cách kết hợp Base64(Header) + Base64(Payload) với SECRET_KEY qua thuật toán đã chọn, dùng để bảo đảm tính toàn vẹn của dữ liệu.

2. Payload của JWT có được mã hóa để che giấu dữ liệu hay không?

Không. Payload chỉ được mã hóa dưới dạng Base64Url (định dạng encode), bất kỳ ai có chuỗi token đều có thể decode và đọc được nội dung bên trong. Do đó, tuyệt đối không đưa các thông tin nhạy cảm như mật khẩu hay token thanh toán vào Payload.

3. Signature có vai trò gì?

Signature dùng để xác thực nguồn gốc và bảo vệ tính toàn vẹn của token. Nó giúp server kiểm tra xem token có thực sự do chính server cấp phát hay không và dữ liệu bên trong có bị chỉnh sửa trên đường truyền hay không.

4. Điều gì xảy ra nếu người dùng tự sửa trường role trong Payload?

Khi người dùng sửa Payload (ví dụ từ "role": "student" thành "role": "admin"), chuỗi Payload sau khi mã hóa lại sẽ không còn khớp với chữ ký Signature ban đầu.

Khi server giải mã và đối soát với SECRET_KEY, hàm kiểm tra chữ ký sẽ thất bại và quăng lỗi ngoại lệ InvalidSignatureError / InvalidTokenError, từ chối yêu cầu truy cập ngay lập tức."""