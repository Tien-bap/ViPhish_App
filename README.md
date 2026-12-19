# ViPhish

ViPhish là ứng dụng nghiên cứu để thu thập, đánh giá và quản lý dữ liệu website phishing có liên quan đến Việt Nam. Repository này dành cho giảng viên và thành viên nhóm cài đặt, xem luồng nghiệp vụ và phát triển tiếp.

## 1. Mục tiêu nghiên cứu

Hệ thống hỗ trợ xây dựng tập dữ liệu có quy trình xem xét và dấu vết nguồn gốc rõ ràng. Bản repository đi kèm **dữ liệu demo tổng hợp**, không phải một phần dữ liệu nghiên cứu đã thu thập.

## 2. Tính năng

- Dashboard với thống kê Collection, Sample, lỗi và nhãn.
- Live Monitoring hiển thị trạng thái worker, tiến độ, telemetry và thống kê theo giai đoạn.
- Collection History hiển thị số liệu đã xác nhận trong SQLite và hỗ trợ thao tác với task đủ điều kiện recovery.
- Thu thập qua URLScan, VN Collection, OpenPhish, Phishunt, TweetFeed và Trusted Safe; F0 chỉ là Collection lịch sử.
- Đánh giá Stage A/B/C/D, Collection, Sample, artifact và lỗi.
- CQF/VRF hỗ trợ gợi ý đánh giá.
- Preflight và Export toàn bộ Sample INCLUDE đủ điều kiện.
- Trang Dữ liệu huấn luyện ML lọc theo trạng thái Stage D mà không thay đổi nhãn.
- TaskService lưu checkpoint bền vững; sau restart chỉ Resume hoặc Stop khi trạng thái worker và checkpoint được xác minh an toàn.

## 3. Kiến trúc

Backend Python dùng SQLite và sáu bảng nghiệp vụ; frontend là HTML/CSS/JavaScript tĩnh. `manager.sh` khởi chạy API và giao diện trên `127.0.0.1`. Playwright dùng Chromium cô lập cho capture. Checkpoint và candidate manifest được lưu trong `data/checkpoints/`, nằm ngoài mã nguồn được theo dõi. Collection chưa kết thúc sẽ chặn tạo Collection mới cho đến khi được Resume hoặc Stop an toàn. Nếu không xác minh được trạng thái worker, giao diện báo lý do và không cung cấp thao tác nguy hiểm.

## 4. Luồng nghiệp vụ

Collection → chuẩn hóa URL → Live Check → Playwright Capture → lưu Sample hoặc Sample Error. Đánh giá theo Stage A (QUALITY/NO_QUALITY), B (VN_RELEVANT/NOT_VN_RELEVANT/UNDETERMINED), C (PHISHING/SAFE/GAMBLING/OTHER/UNLABELED) và D (INCLUDE/EXCLUDE/PENDING). Nhãn chưa được tạo khác với nhãn UNLABELED hoặc PENDING. Stage D là nơi quyết định INCLUDE.

CQF và VRF là công cụ hỗ trợ gán nhãn. ML Preflight/Export dùng toàn bộ INCLUDE đủ điều kiện, không random sampling hoặc chọn lại số lượng.

## 5. Cấu trúc thư mục

- `backend/`: API, repository, database, nghiệp vụ, discovery và capture.
- `frontend/public/app/`: giao diện bốn khu vực.
- `data/viphish.db`: database demo.
- `data/web_collection/captures/demo/`: artifact demo.
- `tests/`: unit, integration, API và browser tests.
- `manager.sh`: lệnh start/stop/status/logs.

## 6. Yêu cầu môi trường

Đã kiểm tra trên Ubuntu Linux với Python 3.14.4, `venv`, Chromium và loopback networking. Mã dùng cú pháp Python 3.10+, nhưng bản phát hành này chưa được kiểm chứng trên các phiên bản Python khác. Chưa xác nhận hỗ trợ Windows hoặc macOS.

## 7. Cài Python dependencies

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

## 8. Cài Playwright và Chromium

```bash
python -m playwright install --with-deps chromium
```

Lệnh này cài browser cần cho Collector. Việc thu thập dùng network/browser isolation của hệ thống; không tắt cơ chế này để chạy Collector.

## 9. Khởi động ứng dụng

```bash
./manager.sh start
```

Mở `http://127.0.0.1:8000`. Có thể chọn cổng khác bằng `./manager.sh start --port 8001`.

## 10. Dừng ứng dụng

```bash
./manager.sh stop
./manager.sh status
```

## 11. Cấu hình URLScan API Key

Nhập key qua mục cấu hình trên Dashboard. Key không nằm trong repository và không cần thiết để mở ứng dụng hay dùng dữ liệu demo. Không lưu key trong file được Git theo dõi.

## 12. Thu thập dữ liệu

Chọn nguồn, chế độ và giới hạn phù hợp trong trang Thu thập. URLScan cần API Key. VN Collection và Blacklist dùng provider tương ứng. Trusted Safe đọc kế hoạch nguồn an toàn đi kèm. F0 chỉ chứa dữ liệu lịch sử. Không đăng nhập, gửi biểu mẫu, vượt CAPTCHA hoặc chạy tệp tải về từ website.

## 13. Stage A/B/C/D

Chọn Collection và Stage trong trang Đánh giá dữ liệu. Gán nhãn chỉ trong điều kiện nghiệp vụ tương ứng. Chưa gán nhãn là không có record; `UNLABELED` và `PENDING` là giá trị nhãn rõ ràng. Stage D gồm INCLUDE, EXCLUDE và PENDING.

## 14. CQF/VRF

CQF và VRF hiển thị gợi ý dựa trên rules hiện có. Người đánh giá kiểm tra kết quả và trạng thái xác nhận của Collection; đây không phải pipeline độc lập.

## 15. Preflight và Export

Trang Dữ liệu huấn luyện ML hiển thị và kiểm tra toàn bộ INCLUDE đủ điều kiện. Chạy Preflight trước Export. Export tạo ZIP cho toàn bộ tập đã kiểm tra; không có chọn số lượng hay random sampling.

## 16. Dữ liệu demo

`data/viphish.db` có 5 Collection và 100 Sample tổng hợp, 20 Sample mỗi nguồn. URL dùng miền dành riêng `example.test`; nội dung HTML, DOM, text và ảnh được dựng để demo, không tải từ website thật. Nhãn trong DB minh họa luồng UI và **không phải ground truth nghiên cứu**. Có mẫu đầy đủ, mẫu thiếu artifact và Sample Error tổng hợp. F0 trong demo chỉ là dữ liệu minh họa.

Các mô tả Collection dạng văn bản cũ vẫn được giữ nguyên. History dựng thống kê còn thiếu từ các hàng SQLite và không cần migration database demo.

## 17. Chạy tests

```bash
python -m pip install -r requirements-test.txt
python -m pytest -q
```

Một số browser integration tests cần Chromium và `websocket-client`. Regression suite được chạy trên Ubuntu; các bài test thu thập thật cần dịch vụ ngoài và không tự chạy trong bộ test chuẩn.

## 18. Giới hạn và an toàn

Ứng dụng chỉ bind loopback. Nội dung website thu thập là không tin cậy. Dùng Collector trong Linux với browser isolation bật và chỉ trong phạm vi được phép. Chưa đánh giá để tuyên bố an toàn tuyệt đối. Demo không cần URLScan key.

## 19. Đóng góp

Tạo nhánh riêng, thêm test hồi quy cho lỗi sửa được, không commit database/artifact thu thập thật hay secret. Mở Pull Request với mô tả thay đổi và kết quả test.

## 20. Giấy phép

Repository này chưa khai báo giấy phép. Hãy liên hệ chủ sở hữu trước khi tái sử dụng hoặc phân phối lại mã nguồn.
