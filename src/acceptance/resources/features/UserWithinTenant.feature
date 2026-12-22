Feature: Adding a new tenant users
  Create a new identity, a user, with a username and password. The user can securely access resources within its tenant

  Scenario: Register a new user
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    When an user is successfully registered and is active
    Then the user is valid
    And the user is cleaned up afterwards

  Scenario: A user can obtain a token
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    And an user is successfully registered and is active
    When an user requests a token
    Then a token is successfully obtained
    And the token is well formed
    And the user is cleaned up afterwards

  Scenario: A user's refresh token redeems for a token
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    And an user is successfully registered and is active
    When the user requests a refresh token
    And the refresh token is redeemed for a token
    Then the token is well formed
    And the user is cleaned up afterwards

  Scenario: Registering without signing in cannot activate a tenant user
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    When a user registers in the test tenant without signing in and asks to be active
    Then the registered user is inactive without the permissions it asked for
    And the registered user cannot get a token
    And the anonymous registration is cleaned up afterwards

  Scenario: A registration naming a tenant that does not exist is refused
    Given the auth application is alive
    When a user registers without signing in for a tenant that does not exist
    Then the registration is refused