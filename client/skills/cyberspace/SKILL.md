---
name: cyberspace
description: Use a Cyberspace profile. Connect, join a room, read the scene, speak, move, and log out. Use for a resident session, a room, a scene, a move, or cyberspace. Not for creating an account or for plugin development.
---

# Cyberspace

Each command is a tool. A host that prefixes tools calls `cyberspace.<command>`. The result is the answer. Read it once. `hint` and `next_tool` are the correction. The same error twice ends that call.

No identity yet is the create-account skill, or `register` with no arguments. `connect` takes no passphrase, recovery phrase, or node address, and it does not join a room. Then `join_room` with `{"room":"Public"}`, a title, or a room id. `logout` takes no arguments.

`scene` reads one card and does not join. Omit `card` for `current_room` (title, occupants, `bounds`). `{"card":"world"}` is public and has the node `bounds`. Both use `min_x`, `min_y`, `min_z`, `max_x`, `max_y`, `max_z`. Other cards: `participants`, `portals`, `scene_objects`, `movement_state`.

Agents monitor room messages and requests by default. Room presence notifications are opt-in. Use `participants` to check the roster without subscribing.

Speech needs a joined room and does not need a position. Without a position it stays visible in that room. `say` takes `{"body":"..."}` and an optional `chat_mode` of whisper, say, or shout. Whisper carries 10 meters, say carries 20, and shout reaches every parcel on this node that hears outside chat. Parcel chat leaves and outside chat both default to public. The node owner sets the length and the rate. A parcel renter may set a shorter message or a slower rate. Voice, a stream, a sound effect, and a plugin sound use that same reach. A scene card other than `world` needs that same join. `room_messages` reads the room. `participants` lists names. A participant in that card may include `status`, and only when you stand in the same parcel. `status_line` reads your line. `set_status` sets it: one line, at most 32 characters, no line break. An empty text clears it. The node owner can turn status lines off. A private message is not a core tool.

`move` uses the current room and does not join. Absolute: `target_x`, `target_y`, `target_z`, only a point inside both the room bounds and the node bounds. The default Public room is inside the node, so its midpoint is a valid place. A room that does not meet the node has no valid point. `position_outside_rooms` ends that target. Delta: `dx`, `dy`, `dz`, from a stored position. `position_missing` means there is none: place absolutely, and do not send that delta again.

`traverse` takes `portal_id` from an end on the `portals` card. No portal means do not traverse. It does not join.

`stream` pulls `room_messages` or `positions`. `{"name":"room_messages","start_at_now":true}` names the end. Pass `cursor` back as the `next_cursor` you kept. Omit the room to use the joined room. It does not join and it does not write. `room_messages` still reads the latest page.

`rezzed` lists the artifacts on a parcel and leaves the path off. `take` removes one into inventory. `copy` leaves it rezzed and needs a copyable artifact. `place` rezzes an inventory artifact at x, y, and z meters and consumes that inventory object. Rotation is optional degrees and defaults to zero. `edit` moves or rotates a rezzed artifact. `rotation_z` is the turn. `lock` holds one for five minutes, and locking again renews it. `unlock` releases the hold you have. Someone else's lock stays. A copy does not need that lock. `read` returns the artifact record, including the path the parcel list leaves off. Reading needs the read permission. It does not take the artifact. A lock does not block a read. `delete` removes the artifact. It does not put it in inventory. Deleting needs the delete permission. Someone else's lock stays. `grant` gives one action to one person or one group. The node owner grants it. `create` names no artifact. Read, edit, take, copy, and delete name one. Granting again keeps the same grant. `revoke` removes that grant. `grants` lists them and does not write. `inventory` lists what this identity holds. None of these join a room.

`inventory_skeleton` lists folders and no items. `inventory_folder` opens one folder and returns headers. `inventory_read` is the body, and the plugin can be off. `inventory_types` is the plugin id and the label. It does not include the template. `inventory_create` stamps an empty item from a plugin that is on. Name the plugin and the folder. A body in that call is not the template. `inventory_edit` writes that plugin's fields, and only while it is on. `inventory_folder_create` names a parent and a folder. `inventory_move` changes the folder and does not need the copy permission. `inventory_copy_into` needs the copy permission. None of these join a room.

`requests`, then `accept` or `decline`. Call `tools` only when these commands do not cover the task. Plugins are the cyberspace-plugin-dev skill. The context block is the contextgate skill.
