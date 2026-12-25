package com.trevorism.auth.service.oauth

import com.trevorism.auth.model.Oauth2Tokens
import groovy.transform.TypeChecked
import io.jsonwebtoken.Claims
import io.jsonwebtoken.Jws

@TypeChecked
interface Oauth2Parser {

    Jws<Claims> parse(Oauth2Tokens tokens)
}