# Gieo Lộc Đầu Năm 🌸

Web **cây đào treo bao lì xì** lời chúc Tết Đinh Mùi 2027 lấy cảm hứng từ Open Me Later. Bạn bè mở link không cần đăng nhập, chọn bao lì xì & sticker Tết để gửi lời chúc. Toàn bộ nội dung được **khóa cứng ở backend** và chỉ mở ra từ **00:00 ngày 06/02/2027 (Mùng 1 Tết, UTC+7)**.

## Tính năng chính
- **Tạo cây đào nhanh:** Không cần đăng ký tài khoản — nhận ngay link chia sẻ `/c/<mã>` và mã truy cập bí mật `TET-XXXX-XXXX` để quản lý trên thiết bị khác.
- **Cây đào SVG tương tác:** Bao lì xì treo trên cành đung đưa nhẹ kèm hiệu ứng hoa đào rơi; lắc/bấm trước Giao thừa để xem đồng hồ đếm ngược.
- **Khóa thời gian phía server (chống F12 xem trộm):** Trước giờ G, API chỉ trả về metadata (mẫu bao lì xì, sticker, vị trí treo), tuyệt đối không trả nội dung lời chúc hay tên người gửi.
- **Đồng bộ giờ server:** Đồng hồ đếm ngược tính theo thời gian server, tránh chỉnh giờ điện thoại để xem sớm.
- **Chế độ lưu trữ linh hoạt:** Dùng **MongoDB Atlas** khi có `MONGODB_URI`, hoặc tự động lưu tạm vào file JSON cục bộ (`data/db.json`) nếu bạn muốn chạy thử ngay trên máy.

## Cài đặt & chạy thử trên máy

```bash
npm install
cp .env.example .env
# Sửa MONGODB_URI trong .env (hoặc để trống để chạy thử bằng JSON cục bộ)
npm start
```

Mở trình duyệt tại `http://localhost:3000`.

### Test nhanh trạng thái "Đã mở Giao thừa"
Đổi biến `UNLOCK_AT_ISO` trong `.env` sang một thời điểm trong quá khứ rồi khởi động lại server:

```env
UNLOCK_AT_ISO=2026-01-01T00:00:00+07:00
```

## Deploy lên Render.com
1. Đẩy mã nguồn lên GitHub.
2. Tạo **Web Service** mới trên Render:
   - **Build Command:** `npm install`
   - **Start Command:** `npm start`
   - **Health Check Path:** `/health`
3. Thêm Environment Variables:
   - `MONGODB_URI`: chuỗi kết nối MongoDB Atlas của bạn.
   - `UNLOCK_AT_ISO`: `2027-02-06T00:00:00+07:00`
