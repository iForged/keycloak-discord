package br.com.luizcarlosvianamelo.keycloak.broker.oidc.mappers;

import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.keycloak.broker.oidc.OIDCIdentityProvider;
import org.keycloak.broker.provider.BrokeredIdentityContext;
import org.keycloak.models.GroupModel;
import org.keycloak.models.IdentityProviderMapperModel;
import org.keycloak.models.KeycloakSession;
import org.keycloak.models.RealmModel;
import org.keycloak.models.UserModel;

import java.util.HashMap;
import java.util.Map;
import java.util.stream.Stream;

import static org.mockito.Mockito.*;

class ClaimToGroupMapperTest {
    private final ClaimToGroupMapper mapper = new ClaimToGroupMapper();
    private final KeycloakSession session = mock(KeycloakSession.class);
    private final RealmModel realm = mock(RealmModel.class);
    private final UserModel user = mock(UserModel.class);
    private final BrokeredIdentityContext context = mock(BrokeredIdentityContext.class);
    private final IdentityProviderMapperModel settings = new IdentityProviderMapperModel();
    private final GroupModel manual = group("Finance");
    private final GroupModel synced = group("Discord-Readers");

    private static GroupModel group(String name) {
        GroupModel group = mock(GroupModel.class);
        when(group.getName()).thenReturn(name);
        return group;
    }

    @BeforeEach
    void configure() {
        settings.setConfig(new HashMap<>(Map.of("claim", "discord-groups", "contains_text", "Discord-")));
        when(realm.getGroupsStream()).thenAnswer(call -> Stream.of(manual, synced));
    }

    private void update(String... entries) {
        var profile = new ObjectMapper().createObjectNode();
        var groups = profile.putArray("discord-groups");
        for (String entry : entries) groups.add(entry);
        when(context.getContextData()).thenReturn(Map.of(OIDCIdentityProvider.USER_INFO, profile));
        mapper.updateBrokeredUser(session, realm, user, settings, context);
    }

    @Test
    void joinsMatchingGroupAndKeepsManualMembershipOutsideFilter() {
        when(user.getGroupsStream()).thenReturn(Stream.of(manual));
        update("Discord-Readers:111111111111111111");
        verify(user).joinGroup(synced);
        verify(user, never()).leaveGroup(any());
    }

    @Test
    void keepsMembershipOnEmptyClaimWhenClearingDisabled() {
        when(user.getGroupsStream()).thenReturn(Stream.of(manual, synced));
        settings.getConfig().put("clearRolesIfNone", "false");
        update();
        verify(user, never()).leaveGroup(any());
        verify(user, never()).joinGroup(any());
    }

    @Test
    void clearOnEmptyIsScopedToConfiguredFilter() {
        when(user.getGroupsStream()).thenReturn(Stream.of(manual, synced));
        settings.getConfig().put("clearRolesIfNone", "true");
        update();
        verify(user).leaveGroup(synced);
        verify(user, never()).leaveGroup(manual);
        verify(user, never()).joinGroup(any());
    }
}
