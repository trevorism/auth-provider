package com.trevorism.auth.controller

import io.micronaut.context.ApplicationContext
import io.micronaut.runtime.server.EmbeddedServer
import org.junit.jupiter.api.Test

import java.net.http.HttpClient
import java.net.http.HttpRequest
import java.net.http.HttpResponse
import java.time.Duration
import java.util.concurrent.TimeUnit

class BlockingRequestIsolationTest {

    @Test
    void testPublishesKeysWhileAnotherRequestBlocksTheOnlyEventLoopThread() {
        EmbeddedServer server = ApplicationContext.run(EmbeddedServer, [
                "micronaut.server.port"                          : -1,
                "micronaut.netty.event-loops.default.num-threads": 1
        ])
        HttpClient client = HttpClient.newBuilder().version(HttpClient.Version.HTTP_1_1).build()
        try {
            client.sendAsync(request(server, "/held"), HttpResponse.BodyHandlers.ofString())
            assert HeldRequestController.entered.await(10, TimeUnit.SECONDS)

            HttpResponse<String> keys = client.send(request(server, "/.well-known/jwks.json"), HttpResponse.BodyHandlers.ofString())

            assert keys.statusCode() == 200
            assert keys.body().contains("RS256")
        } finally {
            HeldRequestController.released.countDown()
            server.close()
        }
    }

    private static HttpRequest request(EmbeddedServer server, String path) {
        HttpRequest.newBuilder(server.URI.resolve(path)).timeout(Duration.ofSeconds(3)).GET().build()
    }
}
