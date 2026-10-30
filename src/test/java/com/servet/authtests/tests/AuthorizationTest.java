package com.servet.authtests.tests;

import org.junit.jupiter.api.Test;

import com.servet.authtests.model.Session;

import io.qameta.allure.Epic;
import io.qameta.allure.Feature;

/** Logged in is not the same as allowed: ownership rules between two normal users. */
@Epic("Spotify Clone API security")
@Feature("Authorization (ownership)")
class AuthorizationTest extends SecurityTest {

    private final Session alice = auth.newUser();
    private final Session bob = auth.newUser();

    @Test
    void a_user_cannot_delete_someone_elses_song() {
        long song = resources.uploadSong(alice.accessToken(), "Alice's song");

        resources.deleteSong(bob.accessToken(), song).then().statusCode(403);
        resources.deleteSong(alice.accessToken(), song).then().statusCode(204);
    }

    /** 404, not 403: a 403 would confirm that the playlist id exists. */
    @Test
    void someone_elses_private_playlist_looks_like_it_does_not_exist() {
        long playlist = resources.createPlaylist(alice.accessToken(), "Private mix", false);

        resources.getPlaylist(bob.accessToken(), playlist).then().statusCode(404);
        resources.getPlaylist(alice.accessToken(), playlist).then().statusCode(200);
    }

    @Test
    void a_public_playlist_can_be_read_but_not_changed_by_others() {
        long playlist = resources.createPlaylist(alice.accessToken(), "Shared mix", true);

        resources.getPlaylist(bob.accessToken(), playlist).then().statusCode(200);
        resources.renamePlaylist(bob.accessToken(), playlist, "Hijacked").then().statusCode(404);
    }
}
