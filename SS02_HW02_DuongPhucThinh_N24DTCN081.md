# BÀI 2: Tối ưu Prompt – Bảo mật thông tin nhạy cảm

## 1. Nội dung Prompt sau khi tối ưu

```text
Hãy viết một class Java hoàn chỉnh có tên VNPayPaymentService để tạo yêu cầu thanh toán trực tuyến qua VNPay. Tuyệt đối không hardcode API Key, HASH_SECRET, mã định danh merchant hoặc bất kỳ thông tin nhạy cảm nào trong mã nguồn; hãy nạp các giá trị bí mật từ biến môi trường bằng System.getenv(), ví dụ VNPAY_HASH_SECRET và VNPAY_TMN_CODE.

Mã nguồn phải kiểm tra các biến môi trường ngay khi khởi tạo: nếu giá trị bị null hoặc rỗng thì ném ra IllegalStateException với thông báo phù hợp để hệ thống dừng an toàn. Hãy cung cấp code Java hoàn chỉnh, có logic tạo tham số thanh toán, sắp xếp tham số, tạo chữ ký HMAC-SHA512 và sinh URL thanh toán; không sử dụng bất kỳ khóa bí mật thật nào trong ví dụ.
```

## 2. Đoạn mã nguồn Java an toàn do AI sinh ra

```java
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.Map;
import java.util.TreeMap;

public class VNPayPaymentService {

    private static final String VNP_URL =
            "https://sandbox.vnpayment.vn/paymentv2/vpcpay.html";

    private static final String VERSION = "2.1.0";
    private static final String COMMAND = "pay";
    private static final String CURRENCY_CODE = "VND";

    private final String hashSecret;
    private final String tmnCode;

    public VNPayPaymentService() {
        this.hashSecret = getRequiredEnv("VNPAY_HASH_SECRET");
        this.tmnCode = getRequiredEnv("VNPAY_TMN_CODE");
    }

    /**
     * Đọc biến môi trường bắt buộc.
     * Nếu biến bị thiếu, null hoặc rỗng thì dừng hệ thống an toàn.
     */
    private static String getRequiredEnv(String variableName) {
        String value = System.getenv(variableName);

        if (value == null || value.trim().isEmpty()) {
            throw new IllegalStateException(
                    "Missing required environment variable: " + variableName
            );
        }

        return value;
    }

    /**
     * Tạo URL thanh toán VNPay.
     *
     * @param orderId   Mã đơn hàng
     * @param amount    Số tiền thanh toán tính theo VND
     * @param orderInfo Nội dung thanh toán
     * @param returnUrl URL nhận kết quả sau thanh toán
     * @param ipAddress Địa chỉ IP của khách hàng
     * @return URL chuyển hướng đến VNPay
     */
    public String createPaymentUrl(
            String orderId,
            long amount,
            String orderInfo,
            String returnUrl,
            String ipAddress
    ) {
        validateInput(
                orderId,
                amount,
                orderInfo,
                returnUrl,
                ipAddress
        );

        DateTimeFormatter formatter =
                DateTimeFormatter.ofPattern("yyyyMMddHHmmss");

        String createDate = LocalDateTime.now().format(formatter);

        String expireDate = LocalDateTime.now()
                .plusMinutes(15)
                .format(formatter);

        Map<String, String> params = new TreeMap<>();

        params.put("vnp_Version", VERSION);
        params.put("vnp_Command", COMMAND);
        params.put("vnp_TmnCode", tmnCode);

        // VNPay sử dụng đơn vị nhỏ hơn theo yêu cầu giao dịch,
        // nên số tiền được nhân 100.
        params.put(
                "vnp_Amount",
                String.valueOf(Math.multiplyExact(amount, 100))
        );

        params.put("vnp_CurrCode", CURRENCY_CODE);
        params.put("vnp_TxnRef", orderId);
        params.put("vnp_OrderInfo", orderInfo);
        params.put("vnp_OrderType", "other");
        params.put("vnp_Locale", "vn");
        params.put("vnp_ReturnUrl", returnUrl);
        params.put("vnp_IpAddr", ipAddress);
        params.put("vnp_CreateDate", createDate);
        params.put("vnp_ExpireDate", expireDate);

        String queryString = buildQueryString(params);

        String secureHash = hmacSHA512(
                hashSecret,
                queryString
        );

        return VNP_URL
                + "?"
                + queryString
                + "&vnp_SecureHash="
                + urlEncode(secureHash);
    }

    /**
     * Kiểm tra dữ liệu đầu vào trước khi tạo giao dịch.
     */
    private void validateInput(
            String orderId,
            long amount,
            String orderInfo,
            String returnUrl,
            String ipAddress
    ) {
        if (orderId == null || orderId.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "orderId must not be null or empty"
            );
        }

        if (amount <= 0) {
            throw new IllegalArgumentException(
                    "amount must be greater than 0"
            );
        }

        if (orderInfo == null || orderInfo.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "orderInfo must not be null or empty"
            );
        }

        if (returnUrl == null || returnUrl.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "returnUrl must not be null or empty"
            );
        }

        if (ipAddress == null || ipAddress.trim().isEmpty()) {
            throw new IllegalArgumentException(
                    "ipAddress must not be null or empty"
            );
        }
    }

    /**
     * Sắp xếp và mã hóa các tham số để tạo query string.
     * TreeMap bảo đảm tham số được sắp xếp theo tên khóa.
     */
    private String buildQueryString(Map<String, String> params) {
        StringBuilder query = new StringBuilder();

        for (Map.Entry<String, String> entry : params.entrySet()) {
            String value = entry.getValue();

            if (value == null || value.isEmpty()) {
                continue;
            }

            if (query.length() > 0) {
                query.append("&");
            }

            query.append(urlEncode(entry.getKey()));
            query.append("=");
            query.append(urlEncode(value));
        }

        return query.toString();
    }

    /**
     * Tạo chữ ký HMAC-SHA512.
     */
    private String hmacSHA512(String secretKey, String data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA512");

            SecretKeySpec secretKeySpec =
                    new SecretKeySpec(
                            secretKey.getBytes(StandardCharsets.UTF_8),
                            "HmacSHA512"
                    );

            mac.init(secretKeySpec);

            byte[] hashBytes = mac.doFinal(
                    data.getBytes(StandardCharsets.UTF_8)
            );

            return bytesToHex(hashBytes);

        } catch (Exception e) {
            throw new IllegalStateException(
                    "Unable to generate VNPay secure hash",
                    e
            );
        }
    }

    /**
     * Chuyển byte array thành chuỗi hexadecimal.
     */
    private String bytesToHex(byte[] bytes) {
        StringBuilder result = new StringBuilder();

        for (byte b : bytes) {
            result.append(String.format("%02x", b));
        }

        return result.toString();
    }

    /**
     * URL encode dữ liệu theo UTF-8.
     */
    private String urlEncode(String value) {
        return URLEncoder.encode(
                value,
                StandardCharsets.UTF_8
        );
    }
}
```

## 3. Giải thích ngắn gọn về tính an toàn

Đoạn mã không hardcode `HASH_SECRET` hoặc thông tin merchant nhạy cảm trong mã nguồn. Thay vào đó, chương trình lấy dữ liệu từ hai biến môi trường `VNPAY_HASH_SECRET` và `VNPAY_TMN_CODE` thông qua `System.getenv()`.

Nếu một trong các biến môi trường bị thiếu, có giá trị `null` hoặc chỉ chứa khoảng trắng, hàm `getRequiredEnv()` sẽ ném ra `IllegalStateException`. Cách xử lý này giúp hệ thống dừng sớm và an toàn thay vì tiếp tục chạy với cấu hình thiếu hoặc không hợp lệ.

Ngoài ra, mã nguồn còn kiểm tra các dữ liệu đầu vào như mã đơn hàng, số tiền, nội dung thanh toán, URL trả về và địa chỉ IP trước khi tạo giao dịch. Điều này góp phần giảm lỗi logic và tăng độ an toàn khi vận hành hệ thống.
