package com.trevorism.auth.signing

import com.google.gson.Gson

import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.nio.charset.StandardCharsets
import java.security.KeyFactory
import java.security.interfaces.RSAPublicKey
import java.security.spec.X509EncodedKeySpec
import java.time.Duration
import java.time.Instant
import java.util.zip.CRC32C

class RestKmsClient implements KmsClient {

    private static final String KMS_API = "https://cloudkms.googleapis.com/v1/"
    private static final String METADATA_TOKEN_URL = "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token"
    private static final Duration TIMEOUT = Duration.ofSeconds(10)
    private static final Duration TOKEN_REFRESH_MARGIN = Duration.ofMinutes(1)

    private final HttpClient httpClient = HttpClient.newBuilder().connectTimeout(TIMEOUT).build()
    private final Gson gson = new Gson()
    private volatile String accessToken
    private volatile Instant accessTokenExpiry = Instant.EPOCH

    @Override
    Map<String, Instant> listEnabledVersions(String cryptoKeyName) {
        Map<String, Instant> versions = [:]
        String pageToken = ""
        while (true) {
            Map page = get(enabledVersionsPath(cryptoKeyName, pageToken))
            page.cryptoKeyVersions.each { Map version -> versions.put(version.name as String, Instant.parse(version.createTime as String)) }
            pageToken = page.nextPageToken ?: ""
            if (!pageToken) {
                return versions
            }
        }
    }

    static String enabledVersionsPath(String cryptoKeyName, String pageToken) {
        return "${cryptoKeyName}/cryptoKeyVersions?filter=state%3DENABLED&pageSize=100&pageToken=${URLEncoder.encode(pageToken, StandardCharsets.UTF_8)}"
    }

    @Override
    RSAPublicKey getPublicKey(String versionName) {
        String pem = get("${versionName}/publicKey").pem
        String base64 = pem.replaceAll(/-----(BEGIN|END) PUBLIC KEY-----/, "").replaceAll(/\s/, "")
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(Base64.decoder.decode(base64))) as RSAPublicKey
    }

    @Override
    byte[] asymmetricSign(String versionName, byte[] sha256Digest) {
        Map body = [digest: [sha256: Base64.encoder.encodeToString(sha256Digest)], digestCrc32c: String.valueOf(crc32c(sha256Digest))]
        Map response = post("${versionName}:asymmetricSign", body)
        if (response.verifiedDigestCrc32c != true) {
            throw new SigningException("KMS did not verify the digest checksum for ${versionName}")
        }
        return Base64.decoder.decode(response.signature as String)
    }

    private Map get(String path) {
        return send(authorized(HttpRequest.newBuilder(URI.create(KMS_API + path))).GET().build())
    }

    private Map post(String path, Map body) {
        HttpRequest request = authorized(HttpRequest.newBuilder(URI.create(KMS_API + path)))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(gson.toJson(body)))
                .build()
        return send(request)
    }

    private HttpRequest.Builder authorized(HttpRequest.Builder builder) {
        return builder.timeout(TIMEOUT).header("Authorization", "Bearer ${currentAccessToken()}")
    }

    private Map send(HttpRequest request) {
        HttpResponse<String> response = sendInterruptibly(request)
        if (response.statusCode() != 200) {
            throw new SigningException("KMS call ${request.method()} ${request.uri().path} failed with ${response.statusCode()}: ${response.body()}")
        }
        return gson.fromJson(response.body(), Map)
    }

    private String currentAccessToken() {
        if (!accessToken || Instant.now().isAfter(accessTokenExpiry - TOKEN_REFRESH_MARGIN)) {
            HttpRequest request = HttpRequest.newBuilder(URI.create(METADATA_TOKEN_URL)).timeout(TIMEOUT).header("Metadata-Flavor", "Google").GET().build()
            HttpResponse<String> response = sendInterruptibly(request)
            if (response.statusCode() != 200) {
                throw new SigningException("Metadata server refused an access token with ${response.statusCode()}")
            }
            Map token = gson.fromJson(response.body(), Map)
            accessToken = token.access_token
            accessTokenExpiry = Instant.now().plusSeconds((token.expires_in as Number).longValue())
        }
        return accessToken
    }

    private HttpResponse<String> sendInterruptibly(HttpRequest request) {
        try {
            return httpClient.send(request, HttpResponse.BodyHandlers.ofString())
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt()
            throw new SigningException("Interrupted while calling ${request.uri().host}", e)
        }
    }

    private static long crc32c(byte[] bytes) {
        CRC32C checksum = new CRC32C()
        checksum.update(bytes)
        return checksum.value
    }
}
