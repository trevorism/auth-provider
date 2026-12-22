Feature: Adding a new tenant application
  Create a new identity, an application, with a clientId and clientSecret. The application can securely access system resources within its tenant

  Scenario: Register a new application
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    When an app is registered with a clientId
    Then an app is successfully registered with a clientId
    And the app is cleaned up afterwards

  Scenario: A client secret can be associated with an application
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    And an app is registered with a clientId
    When a client secret is requested for the registered app
    Then a client secret is successfully generated for the app
    And the app is cleaned up afterwards

  Scenario: A client secret can be updated
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    And an app is registered with a clientId
    When a client secret is requested to be updated for the registered app
    Then a client secret is successfully updated for the app
    And the app is cleaned up afterwards

  Scenario: A tenant app cannot get an internal token for another tenant
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    And an app is registered with a clientId
    And a client secret is requested for the registered app
    And the registered app obtains a token
    When the registered app requests an internal token for another tenant
    Then the internal token is refused
    And the app is cleaned up afterwards

  Scenario: A tenant app gets internal tokens only for its own tenant
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    And an app is registered with a clientId
    And a client secret is requested for the registered app
    And the registered app obtains a token
    When the registered app requests an internal token without naming a tenant
    Then the internal token is for the tenant of the app
    And the app is cleaned up afterwards

  Scenario: A password reset without a platform token is refused
    Given the auth application is alive
    When a password reset is requested without a token
    Then the password reset is refused with status 401

  Scenario: A tenant app can reset passwords only in its own tenant
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    And an app is registered with a clientId
    And a client secret is requested for the registered app
    And the registered app obtains a token
    And the registered app requests an internal token without naming a tenant
    When the internal token is used to reset the password of an unknown user in its own tenant
    Then the password reset is accepted
    When the internal token is used to reset the password of an unknown user in another tenant
    Then the password reset is refused with status 400
    And the app is cleaned up afterwards

  Scenario: A tenant app cannot get an auth service token
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    And an app is registered with a clientId
    And a client secret is requested for the registered app
    And the registered app obtains a token
    When the registered app requests an auth service token
    Then the auth service token is refused
    And the app is cleaned up afterwards
