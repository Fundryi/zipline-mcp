---
name: zipline-mcp
description: Use the Zipline MCP tools to upload, share, find, rename, organise or delete files on a Zipline file host. Use when the user wants a file, screenshot, image, video, log or note uploaded or shared as a link, asks for a nice or permanent link, a short link, a folder on Zipline, or wants to find or clean up uploads.
---

# Zipline MCP

The Zipline server runs somewhere else. It cannot read files on your machine. Pick the tool by where the content is.

## Upload

| Content                                                    | Do this                                                                             |
| ---------------------------------------------------------- | ----------------------------------------------------------------------------------- |
| A file on your machine (any type, any size Zipline allows) | `create_upload_link`, then run the returned command on your machine                 |
| Text you write (notes, code, logs, Markdown)               | `upload_file_to_zipline` with `text` + `filename`                                   |
| A small binary and you have no shell                       | `upload_file_to_zipline` with `content` (standard base64) + `filename`              |
| A public file on the web                                   | `download_external_url`, then `upload_file_to_zipline` with the returned `filePath` |

### Upload link steps

1. Call `create_upload_link`. Pass `folder` (a folder name is fine; a new name is created) and `name` if the user wants a readable URL.
2. Run the command for your OS from the reply on the machine that has the files. Windows: use `curl.exe`, never `curl` in PowerShell. Put every file in this one command, one `-F "file=@<path>"` per file. Quote paths.
3. curl prints JSON. Give the user each `files[].url`. Those are the public links.
4. Do nothing else: the link closes itself about 30 seconds after the files arrive and moves them into the folder. `close_upload_link` closes it at once.

If the upload address does not answer, rerun the same command with the fallback address the reply names. For uploads spread over several commands, pass `autoClose: false` and call `close_upload_link` at the end. A `404 Folder not found` from curl means the link is closed: create a new one.

## Readable, permanent URLs

- `name: "team-logo"` makes `/u/team-logo.png`. Letters, digits, `.`, `-`, `_`, no extension. One file per link when you set `name`.
- `format: "name"` keeps the original file names for every file.
- A taken name fails with `E1009 ... file with the same name already exists`. Nothing is overwritten. Pick another name or ask.
- Rename later: `update_user_file` with the file `id` and `name`.
- Short redirect link to any URL: `shorten_url` with `vanity` (readable) or without (random code).

Uploads never expire unless you pass `deletesAt` (`"1d"`, `"2h"`, `"date=2030-12-31T23:59:59Z"`). Set a password or a view limit afterwards with `update_user_file`.

## Find and manage

- `list_user_files` with `searchQuery` finds files and their IDs. `get_user_file`, `update_user_file` and `delete_user_file` need the ID, not the file name.
- `remote_folder_manager` lists, creates and edits folders. `batch_file_operation` moves or deletes several files.
- `get_usage_stats` and `check_health` report on the account and the server.

## Rules

- Links are public. Never upload secrets, keys, `.env` files or private data unless the user explicitly asks for that exact file.
- Delete, rename, move or change passwords only when the user asks for that change.
- Give the user the links Zipline returned. Do not build URLs yourself.
