package com.servet.authtests.api;

import static io.restassured.RestAssured.given;

import java.util.Map;

import com.servet.authtests.spec.Specs;

import io.restassured.response.Response;

/** Songs and playlists: only what the ownership tests need. */
public class ResourceApi {

    /** A real (tiny) WAV file, so the upload passes the API's content-type and extension checks. */
    private static final byte[] WAV = wav();

    public long uploadSong(String accessToken, String title) {
        return given().spec(Specs.noBody()).header("Authorization", "Bearer " + accessToken)
                .multiPart("title", title).multiPart("artist", "Tester").multiPart("album", "Security")
                .multiPart("file", "tone.wav", WAV, "audio/wav")
                .post("/api/songs")
                .then().statusCode(201).extract().jsonPath().getLong("id");
    }

    public Response deleteSong(String accessToken, long id) {
        return given().spec(Specs.noBody()).header("Authorization", "Bearer " + accessToken).delete("/api/songs/" + id);
    }

    public long createPlaylist(String accessToken, String name, boolean isPublic) {
        return given().spec(Specs.json()).header("Authorization", "Bearer " + accessToken)
                .body(Map.of("name", name, "isPublic", isPublic))
                .post("/api/playlists")
                .then().statusCode(201).extract().jsonPath().getLong("id");
    }

    public Response getPlaylist(String accessToken, long id) {
        return given().spec(Specs.noBody()).header("Authorization", "Bearer " + accessToken).get("/api/playlists/" + id);
    }

    public Response renamePlaylist(String accessToken, long id, String name) {
        return given().spec(Specs.json()).header("Authorization", "Bearer " + accessToken)
                .body(Map.of("name", name, "isPublic", true)).put("/api/playlists/" + id);
    }

    private static byte[] wav() {
        int samples = 800;
        java.nio.ByteBuffer b = java.nio.ByteBuffer.allocate(44 + samples * 2).order(java.nio.ByteOrder.LITTLE_ENDIAN);
        b.put("RIFF".getBytes()).putInt(36 + samples * 2).put("WAVE".getBytes()).put("fmt ".getBytes())
                .putInt(16).putShort((short) 1).putShort((short) 1).putInt(8000).putInt(16000)
                .putShort((short) 2).putShort((short) 16).put("data".getBytes()).putInt(samples * 2);
        return b.array();
    }
}
