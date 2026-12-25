Feature: Administering Users
  Users can be administered on the Trevorism platform

  Scenario: Users on Trevorism can be listed by an administrator
    Given the auth application is alive
    And the auth test tenant is registered
    And an auth test tenant admin user is registered
    When the a list of users is requested
    Then the user list is successfully returned

  Scenario: An app cannot read the user directory
    Given the auth application is alive
    When an app requests the list of users
    Then the user list is refused
