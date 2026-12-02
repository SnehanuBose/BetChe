/*
 * Native Windows C dummy target for testing PE exports, Capstone disassembly,
 * and static PE .data pointer scanning with BetChe.
 */

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

typedef struct PlayerStats {
    int32_t health;
    int32_t max_health;
    float mana;
    uint32_t gold;
    int64_t score;
    char name_utf8[32];
} PlayerStats;

typedef struct WorldNode {
    uint32_t world_id;
    uint32_t reserved;
    PlayerStats *player;
} WorldNode;

typedef struct GameRoot {
    uint64_t magic;
    WorldNode *world;
} GameRoot;

/* Static PE .data global pointer root for automatic static-root pointer discovery */
GameRoot *g_game_root = NULL;

__declspec(dllexport) int __stdcall GetDummyVersion(void) {
    return 1042;
}

__declspec(dllexport) int __stdcall DamagePlayer(int amount) {
    if (g_game_root && g_game_root->world && g_game_root->world->player) {
        g_game_root->world->player->health -= amount;
        return g_game_root->world->player->health;
    }
    return -1;
}

static void print_status(const char *event_name) {
    PlayerStats *p = g_game_root->world->player;
    printf(
        "{\"event\":\"%s\",\"pid\":%lu,\"ptr_size\":%u,\"global_root_ptr\":%llu,"
        "\"root_addr\":%llu,\"world_addr\":%llu,\"player_addr\":%llu,"
        "\"health\":%d,\"mana\":%.3f,\"gold\":%u,\"score\":%lld}\n",
        event_name,
        (unsigned long)GetCurrentProcessId(),
        (unsigned int)sizeof(void *),
        (unsigned long long)(uintptr_t)&g_game_root,
        (unsigned long long)(uintptr_t)g_game_root,
        (unsigned long long)(uintptr_t)g_game_root->world,
        (unsigned long long)(uintptr_t)p,
        p->health,
        p->mana,
        p->gold,
        (long long)p->score
    );
    fflush(stdout);
}

int main(void) {
    g_game_root = (GameRoot *)calloc(1, sizeof(GameRoot));
    g_game_root->magic = 0x424554434845ULL;
    g_game_root->world = (WorldNode *)calloc(1, sizeof(WorldNode));
    g_game_root->world->world_id = 7;
    g_game_root->world->player = (PlayerStats *)calloc(1, sizeof(PlayerStats));
    g_game_root->world->player->health = 100;
    g_game_root->world->player->max_health = 100;
    g_game_root->world->player->mana = 50.0f;
    g_game_root->world->player->gold = 900;
    g_game_root->world->player->score = 42000;
    strcpy(g_game_root->world->player->name_utf8, "NativeBetChePlayer");

    print_status("ready");

    char line[256];
    while (fgets(line, sizeof(line), stdin) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        if (strcmp(line, "quit") == 0) {
            printf("{\"event\":\"bye\"}\n");
            fflush(stdout);
            break;
        } else if (strcmp(line, "status") == 0) {
            print_status("status");
        } else if (strncmp(line, "damage ", 7) == 0) {
            int amt = atoi(line + 7);
            DamagePlayer(amt);
            print_status("status");
        } else if (strcmp(line, "reallocate_player") == 0) {
            PlayerStats *next_p = (PlayerStats *)calloc(1, sizeof(PlayerStats));
            memcpy(next_p, g_game_root->world->player, sizeof(PlayerStats));
            free(g_game_root->world->player);
            g_game_root->world->player = next_p;
            print_status("reallocated");
        }
    }

    free(g_game_root->world->player);
    free(g_game_root->world);
    free(g_game_root);
    return 0;
}
