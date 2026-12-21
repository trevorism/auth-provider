package com.trevorism.auth.controller

import com.trevorism.auth.model.App
import com.trevorism.auth.service.AppRegistrationService
import com.trevorism.secure.Roles
import io.micronaut.security.authentication.Authentication
import org.junit.jupiter.api.Test

class AppControllerTest {

    @Test
    void testGetAppLooksUpTheNumericId() {
        List<String> lookups = []

        App app = controllerRecording(lookups, []).getApp(5721612393381888L)

        assert app.id == "5721612393381888"
        assert lookups == ["5721612393381888"]
    }

    @Test
    void testRemoveAppRemovesTheRecordItLookedUpAsTheCaller() {
        List<String> lookups = []
        List<List> removals = []
        Authentication admin = [getRoles: { [Roles.ADMIN] }, getAttributes: { [:] }] as Authentication

        controllerRecording(lookups, removals).removeApp(5721612393381888L, admin)

        assert lookups == ["5721612393381888"]
        assert removals == [["5721612393381888", admin]]
    }

    private static AppController controllerRecording(List<String> lookups, List<List> removals) {
        AppController controller = new AppController()
        controller.appRegistrationService = [
                getRegisteredApp   : { String id ->
                    lookups << id
                    return new App(id: id)
                },
                removeRegisteredApp: { String id, Authentication authentication ->
                    removals << [id, authentication]
                    return new App(id: id)
                }
        ] as AppRegistrationService
        return controller
    }
}
