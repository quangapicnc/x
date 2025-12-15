#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import subprocess
import time
import os
import shutil
import json
import signal
from datetime import datetime
import asyncio
import aiohttp
from aiohttp import web
from flask import Flask, Response, request as flask_request
import threading
import pytz

from telegram import Update, InlineKeyboardButton, InlineKeyboardMarkup
from telegram.ext import ApplicationBuilder, CommandHandler, ContextTypes


BOT_TOKEN = "8193476800:AAG3Of7sCCpn9WEwdfBGfjRhxPoVn9tpTfc"
CMD = "zmap -p 3128 -w global.txt --rate=1000000 --cooldown-time=10 --probe-module=tcp_synscan --max-sendto-failures=100000 | ./zmap -p 3128"

OUTPUT_FILE = "output.txt"
FINAL_FILE = "proxy.txt"
GROUP_FILE = "groups.json"

ADMINS = ["6081972689", "6926655784"]

is_running = False
current_process = None  
scan_status_info = None  
SCAN_REPEAT = 2

# Thêm biến lưu kết quả scan
scan_results = []

PROXY_FILE_PREFIX = "proxy"
PROXY_FILE_EXT = ".txt"
MAX_PROXY_FILES = 5  

deleted_proxy_files = set()

def is_admin(user_id):
    return str(user_id) in ADMINS



def load_groups():
    if not os.path.exists(GROUP_FILE):
        with open(GROUP_FILE, "w") as f:
            json.dump([], f)
    with open(GROUP_FILE, "r") as f:
        return json.load(f)


def save_groups(groups):
    with open(GROUP_FILE, "w") as f:
        json.dump(groups, f)



def is_scan_complete(line):
    """Check if scan completed"""
    line_lower = line.lower()
    return "zmap: completed" in line_lower or "zmap completed" in line_lower


def parse_scan_status(line):
    import re
    percent = None
    time_left = None
    checked = None
    success = None

    # Find percent and time left
    m = re.search(r'(\d+)% \(([\d\w:]+) left\)', line)
    if m:
        percent = m.group(1)
        time_left = m.group(2)

    # Find checked IPs and success
    m2 = re.search(r'Checked \[(\d+)\] IPs.*Success: (\d+)', line)
    if m2:
        checked = m2.group(1)
        success = m2.group(2)

    return percent, time_left, checked, success

def parse_scan_summary(line):
    """
    Parse summary line like:
    'Imported [6871] IPs Checked [6641] IPs (Success: x, StatusCodeErr: 1, ProxyErr: 6635, Timeout: 77) with 230 open http threads'
    """
    import re
    result = {}
    m = re.search(r'Imported \[(\d+)\] IPs Checked \[(\d+)\] IPs \(Success: (\d+), StatusCodeErr: (\d+), ProxyErr: (\d+), Timeout: (\d+)\)', line)
    if m:
        result['imported'] = int(m.group(1))
        result['checked'] = int(m.group(2))
        result['success'] = int(m.group(3))
        result['statuscodeerr'] = int(m.group(4))
        result['proxyerr'] = int(m.group(5))
        result['timeout'] = int(m.group(6))
    return result

def run_scan_blocking():
    global current_process, scan_status_info, scan_results
    
    current_process = subprocess.Popen(
        CMD,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        shell=True,
        text=True,
        bufsize=1,
        preexec_fn=os.setsid
    )

    scan_completed = False

    scan_status_info = None
    scan_summary = None
    try:
        for line in iter(current_process.stdout.readline, ''):
            if not line:
                break
            
            line = line.strip()
            if line:
                print(line)
                # Update scan status info if line matches
                if "Checked" in line and "Success:" in line:
                    scan_status_info = line
                elif "%" in line and "left" in line:
                    scan_status_info = line

                # Lưu kết quả summary nếu có
                if "Imported [" in line and "IPs Checked [" in line and "Success:" in line:
                    summary = parse_scan_summary(line)
                    if summary:
                        scan_summary = summary

                if is_scan_complete(line):
                    print("[TRIGGER] Scan completed!")
                    scan_completed = True
                    # Lưu kết quả scan vào danh sách
                    if scan_summary:
                        scan_results.append(scan_summary)
                    else:
                        scan_results.append({})
                    # Kill process group
                    try:
                        os.killpg(os.getpgid(current_process.pid), signal.SIGTERM)
                    except:
                        pass
                    break
    
    except Exception as e:
        print(f"[ERROR] Scan error: {e}")
    
    finally:
        try:
            current_process.terminate()
            current_process.wait(timeout=3)
        except:
            try:
                current_process.kill()
                current_process.wait()
            except:
                pass
        current_process = None
    
    return scan_completed


def rename_output():
    if os.path.exists(OUTPUT_FILE):
        if os.path.exists(FINAL_FILE):
            backup = f"{FINAL_FILE}.backup"
            shutil.move(FINAL_FILE, backup)
        shutil.move(OUTPUT_FILE, FINAL_FILE)
        print("[INFO] Renamed output.txt -> proxy.txt")
        return True
    else:
        print("[WARN] output.txt not found!")
        return False



def merge_outputs(files, merged_file):
    lines = set()
    for fname in files:
        if os.path.exists(fname):
            with open(fname, 'r', encoding='utf-8') as f:
                for line in f:
                    line = line.strip()
                    if line:
                        lines.add(line)
    with open(merged_file, 'w', encoding='utf-8') as f:
        for line in lines:
            f.write(line + '\n')
    print(f"[INFO] Merged {files} into {merged_file}")

def get_proxy_file(idx):
    return f"{PROXY_FILE_PREFIX}{'' if idx == 0 else idx}{PROXY_FILE_EXT}"

def list_all_proxy_files():
    # List all proxy*.txt files in the current directory, including dynamically created ones
    files = []
    for fname in os.listdir('.'):
        if fname.startswith(PROXY_FILE_PREFIX) and fname.endswith(PROXY_FILE_EXT):
            files.append(fname)
    return sorted(files, key=lambda f: int(f[5:-4]) if f != "proxy.txt" and f[5:-4].isdigit() else (0 if f == "proxy.txt" else 9999))

def get_proxy_idx_from_filename(filename):
    if filename == "proxy.txt":
        return 0
    if filename.startswith("proxy") and filename.endswith(".txt"):
        num = filename[5:-4]
        if num.isdigit():
            return int(num)
    return None

def get_vn_time(ts=None):
    tz = pytz.timezone('Asia/Ho_Chi_Minh')
    dt = datetime.fromtimestamp(ts if ts else time.time(), tz)
    return dt.strftime("%Y-%m-%d %H:%M:%S")

def get_proxy_files_status():
    # Update: show all proxy*.txt files, not just up to MAX_PROXY_FILES
    status = []
    all_files = list_all_proxy_files()
    for fname in all_files:
        idx = get_proxy_idx_from_filename(fname)
        if fname in deleted_proxy_files:
            status.append({
                "file": fname,
                "updated": False,
                "time": None,
                "deleted": True
            })
        elif os.path.exists(fname):
            mtime = os.path.getmtime(fname)
            status.append({
                "file": fname,
                "updated": True,
                "time": get_vn_time(mtime),
                "deleted": False
            })
        else:
            status.append({
                "file": fname,
                "updated": False,
                "time": None,
                "deleted": False
            })
    return status

async def send_file_to_all(context: ContextTypes.DEFAULT_TYPE, proxy_idx=0):
    print("[DEBUG] send_file_to_all() called")
    
    proxy_file = get_proxy_file(proxy_idx)
    if proxy_file in deleted_proxy_files:
        print(f"[WARN] {proxy_file} is deleted, skip sending")
        return

    if not os.path.exists(proxy_file):
        print(f"[WARN] {proxy_file} not found, skip sending")
        return

    print(f"[DEBUG] {proxy_file} exists")
    
    groups = load_groups()
    print(f"[DEBUG] Loaded {len(groups)} groups: {groups}")
    
    if len(groups) == 0:
        print("[WARN] No groups registered. Use /group <chat_id> to add groups")
        return

    # Count proxies
    try:
        with open(proxy_file, 'r', encoding='utf-8') as f:
            total = sum(1 for _ in f)
    except Exception as e:
        print(f"[ERROR] Cannot read file: {e}")
        total = 0

    print(f"[DEBUG] Found {total} proxies")

    stats = {
        "total": total,
        "port": 3128,
        "type": "HTTP",
        "anonymity": "MIX",
        "time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }

    caption = (
        f"Total Proxy: {stats['total']}\n"
        f"Proxy Type: {stats['type']}\n"
        f"Anonymity: {stats['anonymity']}\n"
        f"Time: {stats['time']}\n"
        f"Port: {stats['port']}\n"
        f"Bot Proxy Scanner\n"
    )

    keyboard = InlineKeyboardMarkup([
        [InlineKeyboardButton("INFO", url="https://telegra.ph/Admin-12-04-13")]
    ])

    success_count = 0
    for chat_id in groups:
        print(f"[DEBUG] Attempting to send to {chat_id}")
        try:
            with open(proxy_file, 'rb') as f:
                await context.bot.send_document(
                    chat_id=chat_id,
                    document=f,
                    caption=caption,
                    reply_markup=keyboard,
                    filename=os.path.basename(proxy_file)
                )
            success_count += 1
            print(f"[OK] Sent to {chat_id}")
        except Exception as e:
            print(f"[ERROR] Failed to send to {chat_id}: {type(e).__name__}: {e}")
    
    print(f"[INFO] Sent file to {success_count}/{len(groups)} groups")

def list_existing_proxy_files():
    files = []
    for fname in os.listdir('.'):
        if fname.startswith(PROXY_FILE_PREFIX) and fname.endswith(PROXY_FILE_EXT):
            if fname not in deleted_proxy_files:
                files.append(fname)
    def proxy_sort_key(f):
        if f == "proxy.txt":
            return 0
        num = f[5:-4]
        return int(num) if num.isdigit() else 0
    return sorted(files, key=proxy_sort_key)

def get_proxy_file_by_index(idx):
    if idx == 0:
        fname = "proxy.txt"
    else:
        fname = f"proxy{idx}.txt"
    if fname not in deleted_proxy_files and not os.path.exists(fname):
        with open(fname, 'w', encoding='utf-8') as f:
            pass
    return fname

async def scan_loop(app):
    global is_running
    scan_count = 0
    while True:
        if not is_running:
            await asyncio.sleep(2)
            continue

        print(f"\n[SYSTEM] Starting scan cycle...")

        loop = asyncio.get_event_loop()
        scan_completed = await loop.run_in_executor(None, run_scan_blocking)
        if scan_completed:
            if scan_count == 0:
                if os.path.exists(OUTPUT_FILE):
                    shutil.move(OUTPUT_FILE, "output1.txt")
                    print("[SYSTEM] First scan done, renamed output.txt -> output1.txt")
                else:
                    print("[WARN] output.txt not found after first scan.")
            elif scan_count == 1:
                if os.path.exists("output1.txt") and os.path.exists(OUTPUT_FILE):
                    merge_outputs(["output1.txt", OUTPUT_FILE], FINAL_FILE)
                    print("[SYSTEM] Second scan done, merged output1.txt and output.txt -> proxy.txt")
                    await send_file_to_all(app, proxy_idx=0)
                else:
                    print("[WARN] output1.txt or output.txt not found after second scan.")
            else:
                if os.path.exists(OUTPUT_FILE):
                    shutil.move(OUTPUT_FILE, FINAL_FILE)
                    print("[SYSTEM] Scan done, updated proxy.txt")
                    await send_file_to_all(app, proxy_idx=0)
                else:
                    print("[WARN] output.txt not found after scan.")
            scan_count += 1
        else:
            print(f"[WARN] Scan ended without completion signal")
            await asyncio.sleep(5)

        print("[SYSTEM] Waiting 3s before next scan cycle...\n")
        await asyncio.sleep(3)

def make_proxy_route(idx):
    def proxyx():
        fname = get_proxy_file_by_index(idx)
        if not os.path.exists(fname):
            with open(fname, 'w', encoding='utf-8') as f:
                pass
            return Response(
                f"New file created: {fname}",
                mimetype='text/plain'
            )
        with open(fname, 'r', encoding='utf-8') as f:
            lines = [line.strip() for line in f if line.strip()]
        if not lines:
            content = "Proxy does not exist yet"
        else:
            content = "\n".join(lines)
        return Response(content, mimetype='text/plain')
    proxyx.__name__ = f"proxy{idx}_route"
    return proxyx

def start_flask_server():
    app = Flask(__name__)

    @app.route('/proxy')
    def proxy():
        delete_file = flask_request.args.get('delete')
        if delete_file:
            idx = get_proxy_idx_from_filename(delete_file)
            fname = delete_file
            if idx is not None and fname in [get_proxy_file(i) for i in range(MAX_PROXY_FILES)]:
                try:
                    if os.path.exists(fname):
                        os.remove(fname)
                    deleted_proxy_files.add(fname)
                    return Response(f"Deleted {fname} and stopped updating it.", mimetype='text/plain')
                except Exception as e:
                    return Response(f"Error deleting {fname}: {e}", status=500, mimetype='text/plain')
            else:
                return Response("Invalid file name.", status=400, mimetype='text/plain')
        fname = get_proxy_file_by_index(0)
        with open(fname, 'r', encoding='utf-8') as f:
            lines = [line.strip() for line in f if line.strip()]
        if not lines:
            content = "Proxy does not exist yet"
        else:
            content = "\n".join(lines)
        return Response(content, mimetype='text/plain')

    for idx in range(1, 1000):
        app.add_url_rule(f"/proxy{idx}", view_func=make_proxy_route(idx))

    @app.route('/check')
    def check():
        status = get_proxy_files_status()
        lines = []
        for s in status:
            proxy_count = 0
            if s["updated"] and not s.get("deleted"):
                try:
                    with open(s["file"], 'r', encoding='utf-8') as f:
                        proxy_count = sum(1 for line in f if line.strip())
                except Exception:
                    proxy_count = 0
            if s.get("deleted"):
                lines.append(f"{s['file']}: Deleted and stopped updating")
            elif s["updated"]:
                lines.append(f"{s['file']}: Updated at {s['time']} | Proxies: {proxy_count}")
            else:
                lines.append(f"{s['file']}: Not updated yet")
        return Response("\n".join(lines), mimetype='text/plain')

    print("[HTTP] Proxy server started at http://0.0.0.0:8080/proxy")
    app.run(host='0.0.0.0', port=8080, threaded=True)

async def post_init(app):
    asyncio.create_task(scan_loop(app))
    threading.Thread(target=start_flask_server, daemon=True).start()


async def cmd_on(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return await update.message.reply_text("You cannot use this command.")

    global is_running
    if is_running:
        return await update.message.reply_text("Scan is already RUNNING. Please /off or /stop before starting again.")
    is_running = True
    await update.message.reply_text("Started continuous scanning!")


async def cmd_off(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return await update.message.reply_text("You cannot use this command.")

    global is_running, current_process
    is_running = False
    
    if current_process:
        try:
            os.killpg(os.getpgid(current_process.pid), signal.SIGTERM)
        except:
            pass
    
    await update.message.reply_text("Scan stopped.")


async def cmd_stop(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return await update.message.reply_text("You cannot use this command.")

    global is_running, current_process
    is_running = False
    
    if current_process:
        try:
            os.killpg(os.getpgid(current_process.pid), signal.SIGTERM)
        except:
            pass
    
    await update.message.reply_text("Stopped scanning! Sending last file...")
    
    if os.path.exists(OUTPUT_FILE):
        rename_output()
    
    await send_file_to_all(context)


async def cmd_group(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return await update.message.reply_text("You cannot use this command.")

    if len(context.args) == 0:
        return await update.message.reply_text("Usage: /group <chat_id>")

    groups = load_groups()
    chat = context.args[0]

    if chat not in groups:
        groups.append(chat)
        save_groups(groups)
        await update.message.reply_text(f"Added chat: {chat}")
    else:
        await update.message.reply_text(f"Chat {chat} already exists")


async def cmd_rm(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return await update.message.reply_text("You cannot use this command.")

    if len(context.args) == 0:
        return await update.message.reply_text("Usage: /rm <index>")

    groups = load_groups()
    
    try:
        idx = int(context.args[0])
    except ValueError:
        return await update.message.reply_text("Index must be a number!")

    if 0 <= idx < len(groups):
        removed = groups.pop(idx)
        save_groups(groups)
        await update.message.reply_text(f"Removed: {removed}")
    else:
        await update.message.reply_text(f"Index out of range! (0-{len(groups)-1})")


async def cmd_show(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return await update.message.reply_text("You cannot use this command.")

    groups = load_groups()
    
    if len(groups) == 0:
        return await update.message.reply_text("No groups registered yet.")
    
    text = "Registered Groups\n\n" + "\n".join([f"{i}. {g}" for i, g in enumerate(groups)])
    await update.message.reply_text(text)


async def cmd_status(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return await update.message.reply_text("? You cannot use this command.")
    
    status = "RUNNING" if is_running else "STOPPED"
    groups_count = len(load_groups())
    file_exists = "Yes" if os.path.exists(FINAL_FILE) else "No"

    text = (
        f"Bot Status\n"
        f"Status: {status}\n"
        f"Groups: {groups_count}\n"
        f"Proxy file exists: {file_exists}\n"
        f"SCAN_REPEAT: {SCAN_REPEAT}\n"
        f"Scan results ({len(scan_results)}/{SCAN_REPEAT}):\n"
    )
    # Hiển thị kết quả từng lần scan
    if scan_results:
        for idx, res in enumerate(scan_results):
            if res:
                text += (
                    f"  Scan {idx+1}: Imported [{res.get('imported',0)}] IPs, "
                    f"Checked [{res.get('checked',0)}] IPs, "
                    f"Success: {res.get('success',0)}, "
                    f"StatusCodeErr: {res.get('statuscodeerr',0)}, "
                    f"ProxyErr: {res.get('proxyerr',0)}, "
                    f"Timeout: {res.get('timeout',0)}\n"
                )
            else:
                text += f"  Scan {idx+1}: No summary data\n"
    else:
     text += "No scan results yet.\n"

    global scan_status_info
    if scan_status_info:
        percent, time_left, checked, success = parse_scan_status(scan_status_info)
        text += "\nScan Progress:\n"
        text += f"{scan_status_info}\n"
        if percent:
            text += f"Percent: {percent}%\n"
        if time_left:
            text += f"Time left: {time_left}\n"
        if checked:
            text += f"Checked IPs: {checked}\n"
        if success:
            text += f"Success: {success}\n"

    await update.message.reply_text(text)


async def cmd_send(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return await update.message.reply_text("You cannot use this command.")
    
    await update.message.reply_text("Attempting to send file...")
    await send_file_to_all(context)
    await update.message.reply_text("Send command executed. Check console for details.")


async def cmd_help(update: Update, context: ContextTypes.DEFAULT_TYPE):
    help_text = (
        "Proxy Scanner Bot Commands\n\n"
        "Scan Control:\n"
        "/off - Stop scanning\n"
        "/on - Start continuous scanning\n"
        "/stop - Stop scan and send current file\n"
        "/status - Show bot status\n"
        "/send - Manually send proxy file\n\n"
        "Group Management\n"
        "/group <chat_id> - Add chat to send files\n"
        "/rm <index> - Remove chat by index\n"
        "/showgroup - List all registered chats\n\n"
        "/proxycheck - Check status of proxy files\n\n"
        "/help - Show this help"
        "/start - Alias for /help"
    )
    await update.message.reply_text(help_text)


async def cmd_proxycheck(update: Update, context: ContextTypes.DEFAULT_TYPE):
    if not is_admin(update.effective_user.id):
        return await update.message.reply_text("You cannot use this command.")

    status = get_proxy_files_status()
    lines = []
    need_update_count = 0
    for s in status:
        proxy_count = 0
        if s["updated"] and not s.get("deleted"):
            try:
                with open(s["file"], 'r', encoding='utf-8') as f:
                    proxy_count = sum(1 for line in f if line.strip())
            except Exception:
             proxy_count = 0
        if s.get("deleted"):
            lines.append(f"{s['file']}: Deleted and stopped updating")
        elif s["updated"]:
            lines.append(f"{s['file']}: Updated at {s['time']} | Proxies: {proxy_count}")
        else:
            lines.append(f"{s['file']}: Not updated yet")
            need_update_count += 1
    lines.append(f"\nFiles need update: {need_update_count}")
    await update.message.reply_text("\n".join(lines))


def main():
    app = ApplicationBuilder().token(BOT_TOKEN).post_init(post_init).build()

    app.add_handler(CommandHandler("on", cmd_on))
    app.add_handler(CommandHandler("off", cmd_off))
    app.add_handler(CommandHandler("stop", cmd_stop))
    app.add_handler(CommandHandler("send", cmd_send))
    app.add_handler(CommandHandler("group", cmd_group))
    app.add_handler(CommandHandler("rm", cmd_rm))
    app.add_handler(CommandHandler("showgroup", cmd_show))
    app.add_handler(CommandHandler("status", cmd_status))
    app.add_handler(CommandHandler("proxycheck", cmd_proxycheck))  
    app.add_handler(CommandHandler("help", cmd_help))
    app.add_handler(CommandHandler("start", cmd_help))

    print("[BOT] Starting...")
    print(f"[BOT] Admin: {ADMINS}")
    print(f"[BOT] Command: {CMD}")
    app.run_polling()


if __name__ == "__main__":
    main()