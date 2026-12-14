# ViPhish

ViPhish là ứng dụng nghiên cứu để thu thập, đánh giá và quản lý dữ liệu website phishing có liên quan đến Việt Nam. Repository này dành cho giảng viên và thành viên nhóm cài đặt, xem luồng nghiệp vụ và phát triển tiếp.

## 1. Mục tiêu nghiên cứu

Hệ thống hỗ trợ xây dựng tập dữ liệu có quy trình xem xét và dấu vết nguồn gốc rõ ràng. Bản repository đi kèm **dữ liệu demo tổng hợp**, không phải một phần dữ liệu nghiên cứu đã thu thập.

## 2. Tính năng

- Dashboard với thống kê Collection, Sample, lỗi và nhãn.
- Thu thập qua URLScan, VN Collection, OpenPhish, Phishunt, TweetFeed và Trusted Safe; F0 chỉ là Collection lịch sử.
- Đánh giá Stage A/B/C/D, Collection, Sample, artifact và lỗi.
- CQF/VRF hỗ trợ gợi ý đánh giá.
- Preflight và Export toàn bộ Sample INCLUDE đủ điều kiện.
- TaskService quản lý worker và tiến độ trong phiên chạy.

## 3. Kiến trúc

Backend Python dùng SQLite và sáu bảng nghiệp vụ; frontend là HTML/CSS/JavaScript tĩnh. `manager.sh` khởi chạy API và giao diện trên `127.0.0.1`. Playwright dùng Chromium cô lập cho capture. Trạng thái Task vận hành nằm trong RAM và không được khôi phục sau khi backend khởi động lại.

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

## 6. Nền tảng và giới hạn tương thích

- **Đã kiểm thử:** Ubuntu Linux với Python 3.14.4, `venv`, Chromium và loopback networking.
- Mã dùng cú pháp Python 3.10 trở lên; các phiên bản Python khác với 3.14.4 chưa được kiểm chứng cho bản phát hành này.
- Chưa xác minh chạy ViPhish trực tiếp trên Windows. WSL2 và máy ảo Ubuntu bên dưới là hướng dẫn triển khai, chưa phải nền tảng đã được kiểm thử của dự án.
- Ứng dụng chỉ lắng nghe trên `127.0.0.1`; không truy cập trực tiếp qua IP LAN hoặc IP của máy ảo. Hướng dẫn máy ảo dùng SSH tunnel để giữ giới hạn này.

## 7. Linux (Ubuntu): cài đặt và chạy

### 7.1. Yêu cầu và lấy mã nguồn

Repository GitHub là Private. Tài khoản cần được mời vào repository và phải cấu hình xác thực HTTPS trước khi clone. Nếu dùng GitHub CLI, cài `gh` theo [hướng dẫn chính thức](https://github.com/cli/cli#installation), sau đó chạy:

```bash
gh auth login --web --git-protocol https
gh auth setup-git
```

Không đưa token hoặc thông tin đăng nhập vào URL, README hay file được Git theo dõi. Clone nhánh làm việc `develop`:

```bash
git clone --branch develop https://github.com/Tien-bap/ViPhish_App.git
cd ViPhish
```

Cài các gói Ubuntu mà `manager.sh` và Playwright cần:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip iproute2 procps util-linux
```

`requirements.txt` cài các thư viện Python đã pin trong mã nguồn: Pillow, Playwright, aiohttp và tqdm. `manager.sh` dùng `ss` từ `iproute2`, `ps` từ `procps` và `flock`/`setsid` từ `util-linux`.

### 7.2. Tạo virtual environment và cài Python dependencies

Chạy trong thư mục `ViPhish`:

```bash
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Giữ virtual environment đã kích hoạt khi chạy các lệnh tiếp theo. `manager.sh` sẽ dùng Python của environment này.

### 7.3. Cài Playwright và Chromium

```bash
python -m playwright install --with-deps chromium
```

Lệnh này cài Chromium cùng các thư viện hệ thống cần thiết trên Ubuntu; có thể yêu cầu quyền `sudo`. Việc thu thập dùng network/browser isolation của hệ thống; không tắt cơ chế này để chạy Collector.

### 7.4. Khởi động, kiểm tra và dừng

```bash
./manager.sh start
./manager.sh status
```

Mở giao diện trên chính máy Ubuntu tại [http://127.0.0.1:8000](http://127.0.0.1:8000). Có thể chọn cổng khác, ví dụ `./manager.sh start --port 8001`; khi đó truy cập `http://127.0.0.1:8001`.

Theo dõi log trực tiếp (nhấn `Ctrl+C` để thoát chế độ theo dõi):

```bash
./manager.sh logs -f
```

Dừng ứng dụng và kiểm tra trạng thái:

```bash
./manager.sh stop
./manager.sh status
```

## 8. Windows 10/11

Chạy ViPhish trực tiếp trên Windows chưa được kiểm chứng. Dùng Ubuntu qua WSL2 (khuyến nghị) hoặc cài Ubuntu trong máy ảo. Cả hai cách đều cần thực hiện các lệnh cài đặt Linux ở mục 7 bên trong Ubuntu.

### 8.1. Phương án A — WSL2 + Ubuntu (khuyến nghị)

Mở PowerShell bằng quyền Administrator và cài WSL2 cùng Ubuntu:

```powershell
wsl --install -d Ubuntu
```

Làm theo yêu cầu của Windows để hoàn tất cài đặt và tạo user Ubuntu. Lệnh cài WSL cần Windows 10 phiên bản 2004 (build 19041) trở lên hoặc Windows 11; xem [hướng dẫn cài WSL của Microsoft](https://learn.microsoft.com/windows/wsl/install) nếu máy cần quy trình cài thủ công. Kiểm tra distro đang chạy WSL2:

```powershell
wsl --list --verbose
```

Nếu cột `VERSION` của Ubuntu là `1`, chuyển distro sang WSL2 bằng tên hiển thị trong danh sách, ví dụ:

```powershell
wsl --set-version Ubuntu 2
```

Mở ứng dụng Ubuntu từ Start hoặc chạy `wsl -d Ubuntu`. Trong terminal Ubuntu, clone repository Private sau khi cấu hình xác thực HTTPS rồi làm theo mục 7 để cài dependencies và Playwright. Khởi động ứng dụng bằng `./manager.sh start`.

WSL2 mặc định chuyển tiếp cổng localhost của Linux sang Windows. Mở trình duyệt Windows tại [http://localhost:8000](http://localhost:8000). Nếu localhost forwarding đã bị tắt trong `%UserProfile%\.wslconfig`, bật lại như sau rồi chạy `wsl --shutdown` trong PowerShell và mở lại Ubuntu:

```ini
[wsl2]
localhostForwarding=true
```

Tham khảo [mạng trong WSL](https://learn.microsoft.com/windows/wsl/networking) và [cấu hình WSL](https://learn.microsoft.com/windows/wsl/wsl-config). Ứng dụng chỉ được chuyển tiếp tới localhost của Windows, không mở cổng cho LAN.

### 8.2. Phương án B — Máy ảo Ubuntu

Cài Ubuntu 64-bit từ [Ubuntu ISO](https://ubuntu.com/download/desktop) trong VirtualBox hoặc VMware Workstation. Cấu hình mạng để Windows host liên lạc riêng với VM:

- **VirtualBox:** VM Settings → Network → Adapter 1 chọn NAT để VM có Internet; bật Adapter 2 và chọn Host-only Adapter. Host-only DHCP thường tự cấp IP cho VM.
- **VMware Workstation:** VM Settings → Network Adapter chọn Host-only (thường là VMnet1). Nếu VM cần Internet, thêm network adapter NAT.

Host-only tạo mạng riêng giữa Windows host và VM. Tài liệu: [Host-only networking của VirtualBox](https://docs.oracle.com/en/virtualization/virtualbox/7.2/user/networkingdetails.html) và [các kiểu mạng của VMware Workstation](https://knowledge.broadcom.com/external/article/309842/understanding-networking-types-in-hosted.html).

Trong Ubuntu VM, hoàn tất mục 7. Cài SSH server để tạo tunnel từ Windows tới loopback của VM:

```bash
sudo apt update
sudo apt install -y openssh-server
sudo systemctl enable --now ssh
ip -4 -brief addr
```

Ghi lại địa chỉ IP trên adapter Host-only của VM. Nếu lệnh `ssh` chưa có trên Windows, cài **OpenSSH Client** trong Settings → System → Optional features → Add an optional feature. Từ PowerShell, mở tunnel (thay `ubuntu_user` và `VM_HOST_ONLY_IP` bằng user Ubuntu và IP Host-only vừa xem):

```powershell
ssh -N -L 18000:127.0.0.1:8000 ubuntu_user@VM_HOST_ONLY_IP
```

Giữ cửa sổ tunnel mở và truy cập từ trình duyệt Windows tại [http://127.0.0.1:18000](http://127.0.0.1:18000). Tunnel này chuyển kết nối tới `127.0.0.1:8000` bên trong VM, phù hợp với cách ứng dụng bind loopback. Không dùng địa chỉ IP của VM để truy cập trực tiếp vào cổng 8000. Dừng tunnel bằng `Ctrl+C`; dừng ViPhish trong terminal Ubuntu bằng `./manager.sh stop`. Xem thêm [OpenSSH Client trên Windows](https://learn.microsoft.com/en-us/windows-server/administration/openssh/openssh_install_firstuse) và [cài OpenSSH server trên Ubuntu](https://ubuntu.com/server/docs/service-openssh/).

## 9. Cấu hình URLScan API Key

Nhập key qua mục cấu hình trên Dashboard. Key không nằm trong repository và không cần thiết để mở ứng dụng hay dùng dữ liệu demo. Không lưu key trong file được Git theo dõi.

## 10. Thu thập dữ liệu

Chọn nguồn, chế độ và giới hạn phù hợp trong trang Thu thập. URLScan cần API Key. VN Collection và Blacklist dùng provider tương ứng. Trusted Safe đọc kế hoạch nguồn an toàn đi kèm. F0 chỉ chứa dữ liệu lịch sử. Không đăng nhập, gửi biểu mẫu, vượt CAPTCHA hoặc chạy tệp tải về từ website.

## 11. Stage A/B/C/D

Chọn Collection và Stage trong trang Đánh giá dữ liệu. Gán nhãn chỉ trong điều kiện nghiệp vụ tương ứng. Chưa gán nhãn là không có record; `UNLABELED` và `PENDING` là giá trị nhãn rõ ràng. Stage D gồm INCLUDE, EXCLUDE và PENDING.

## 12. CQF/VRF

CQF và VRF hiển thị gợi ý dựa trên rules hiện có. Người đánh giá kiểm tra kết quả và trạng thái xác nhận của Collection; đây không phải pipeline độc lập.

## 13. Preflight và Export

Trang Dữ liệu huấn luyện ML hiển thị và kiểm tra toàn bộ INCLUDE đủ điều kiện. Chạy Preflight trước Export. Export tạo ZIP cho toàn bộ tập đã kiểm tra; không có chọn số lượng hay random sampling.

## 14. Dữ liệu demo

`data/viphish.db` có 5 Collection và 100 Sample tổng hợp, 20 Sample mỗi nguồn. URL dùng miền dành riêng `example.test`; nội dung HTML, DOM, text và ảnh được dựng để demo, không tải từ website thật. Nhãn trong DB minh họa luồng UI và **không phải ground truth nghiên cứu**. Có mẫu đầy đủ, mẫu thiếu artifact và Sample Error tổng hợp. F0 trong demo chỉ là dữ liệu minh họa.

Dữ liệu nghiên cứu đầy đủ tại môi trường làm việc có 54.965 Sample và Frozen ML Dataset 311 Sample. Các số liệu này không nằm trong repository.

## 15. Chạy tests

```bash
python -m pip install -r requirements-test.txt
python -m pytest -q
```

Một số browser integration tests cần Chromium và `websocket-client`. Regression suite được chạy trên Ubuntu; các bài test thu thập thật cần dịch vụ ngoài và không tự chạy trong bộ test chuẩn.

## 16. Giới hạn và an toàn

Ứng dụng chỉ bind loopback. Nội dung website thu thập là không tin cậy. Dùng Collector trong Linux với browser isolation bật và chỉ trong phạm vi được phép. Chưa đánh giá để tuyên bố an toàn tuyệt đối. Demo không cần URLScan key.

## 17. Đóng góp

Tạo nhánh riêng, thêm test hồi quy cho lỗi sửa được, không commit database/artifact thu thập thật hay secret. Mở Pull Request với mô tả thay đổi và kết quả test.

## 18. Giấy phép

Repository này chưa khai báo giấy phép. Hãy liên hệ chủ sở hữu trước khi tái sử dụng hoặc phân phối lại mã nguồn.
