package com.trevorism.auth.controller

import io.micronaut.http.MediaType
import io.micronaut.http.annotation.Controller
import io.micronaut.http.annotation.Get

import java.util.concurrent.CountDownLatch
import java.util.concurrent.TimeUnit

@Controller("/held")
class HeldRequestController {

    static final CountDownLatch entered = new CountDownLatch(1)
    static final CountDownLatch released = new CountDownLatch(1)

    @Get(produces = MediaType.TEXT_PLAIN)
    String hold() {
        entered.countDown()
        released.await(10, TimeUnit.SECONDS)
        "released"
    }
}
