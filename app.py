#!/usr/bin/env python3
import os
import json
import uuid
import hmac
import hashlib
import requests
from datetime import datetime
import sys
from functools import wraps
from flask import (
    Flask, request, jsonify, render_template, session,
    redirect, url_for, flash, send_file, abort
)
from werkzeug.security import generate_password_hash, check_password_hash

app = Flask(__name__)
app.secret_key = os.environ.get('SECRET_KEY', 'your-secret-key-change-this-in-production')

# The secret MUST match the OVA's CONFIG["secret"]
FLAG_GENERATION_SECRET = os.environ.get("FLAG_GENERATION_SECRET", "CHANGE_ME_SUPER_SECRET")

# Data file paths
DATA_DIR = 'data'
USERS_FILE = os.path.join(DATA_DIR, 'users.json')
CHALLENGES_FILE = os.path.join(DATA_DIR, 'challenges.json')
SCORES_FILE = os.path.join(DATA_DIR, 'scores.json')
SUBMISSIONS_FILE = os.path.join(DATA_DIR, 'submissions.json')
ANNOUNCEMENTS_FILE = os.path.join(DATA_DIR, 'announcements.json')
CONFIG_FILE = os.path.join(DATA_DIR, 'config.json')
LOGINS_FILE = os.path.join(DATA_DIR, 'logins.json')
TEAMS_FILE = os.path.join(DATA_DIR, 'teams.json')
HINTS_FILE = os.path.join(DATA_DIR, 'hints.json')

# ==============
# JSON helpers
# ==============
def load_json(filename):
    try:
        with open(filename, 'r') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        return []

def save_json(filename, data):
    with open(filename, 'w') as f:
        json.dump(data, f, indent=2)

def get_config():
    try:
        with open(CONFIG_FILE, 'r') as f:
            return json.load(f)
    except (FileNotFoundError, json.JSONDecodeError):
        default_config = {
            "ctf_active": False,
            "ctf_start": "",
            "ctf_end": "",
            "dynamic_scoring": True,
            "team_mode": False,
            "rate_limit": 5,
            "min_score": 25,
            "telegram_bot_token": "",
            "telegram_chat_id": ""
        }
        save_json(CONFIG_FILE, default_config)
        return default_config

# =====================
# Auth decorators
# =====================
def login_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('You must be logged in to view this page.', 'error')
            return redirect(url_for('login'))
        return f(*args, **kwargs)
    return decorated

def admin_required(f):
    @wraps(f)
    def decorated(*args, **kwargs):
        if 'user_id' not in session:
            flash('Admin access required!', 'error')
            return redirect(url_for('login'))
        users = load_json(USERS_FILE)
        user = next((u for u in users if u['id'] == session['user_id']), None)
        if not user or not user.get('is_admin', False):
            flash('Admin access required!', 'error')
            return redirect(url_for('dashboard'))
        return f(*args, **kwargs)
    return decorated

# ======================
# Utilities / features
# ======================
def log_submission(user_id, challenge_id, flag, success, ip):
    submissions = load_json(SUBMISSIONS_FILE)
    submissions.append({
        "timestamp": datetime.now().isoformat(),
        "user_id": user_id,
        "challenge_id": challenge_id,
        "flag": flag,
        "success": success,
        "ip": ip
    })
    save_json(SUBMISSIONS_FILE, submissions)

def calculate_dynamic_score(base_score, solves, total_users):
    config = get_config()
    if not config.get('dynamic_scoring', True):
        return base_score
    if total_users == 0:
        return base_score
    solve_percentage = solves / total_users
    deduction = int(base_score * 0.4 * solve_percentage)
    final_score = max(config.get('min_score', 25), base_score - deduction)
    return final_score

def generate_avatar_url(user):
    seed = user.get('avatar_seed', user['id'])
    return f"https://api.dicebear.com/7.x/adventurer-neutral/svg?seed={seed}&size=200"

def get_hint_penalty(user_id, challenge_id, base_score):
    hints_data = load_json(HINTS_FILE)
    hints_taken = [h for h in hints_data if h['user_id'] == user_id and h['challenge_id'] == challenge_id]
    penalty_per_hint = int(base_score * 0.10)
    return penalty_per_hint * len(set(h['hint_index'] for h in hints_taken))

# --- Hash-chaining logic (must match OVA) ---
def generate_flag_suffixes(email, chal_id, secret, flag_count):
    md5_email = hashlib.md5(email.encode()).hexdigest()
    suffixes = []
    current_hash = None
    for i in range(flag_count):
        if i == 0:
            message = chal_id + md5_email + secret
        else:
            message = chal_id + current_hash + secret
        current_hash = hmac.new(secret.encode(), message.encode(), hashlib.sha256).hexdigest()
        suffixes.append(current_hash[-10:])
    return suffixes

def generate_full_flags(email, chal_id, secret, base_flags_data):
    base_flag_strings = [f['base_flag'] for f in base_flags_data]
    flag_count = len(base_flag_strings)
    suffixes = generate_flag_suffixes(email, chal_id, secret, flag_count)
    full_flags = []
    for i, base in enumerate(base_flag_strings):
        suffix = suffixes[i]
        if base.endswith("}"):
            new_flag = base[:-1] + "_" + suffix + "}"
        else:
            new_flag = base + "_" + suffix
        full_flags.append({"flag": new_flag, "id": base_flags_data[i]['id']})
    return full_flags

def pre_generate_flags_for_user(user, challenges):
    user.setdefault('pre_generated_flags', {})
    for challenge in challenges:
        dynamic_base_flags = [f for f in challenge.get('flags', []) if f.get('type') == 'dynamic']
        if dynamic_base_flags:
            user['pre_generated_flags'][challenge['id']] = generate_full_flags(
                user['email'], challenge['id'], FLAG_GENERATION_SECRET, dynamic_base_flags
            )
    return user

def send_file_to_telegram(file_path, bot_token, chat_id):
    if not bot_token or not chat_id:
        return
    url = f"https://api.telegram.org/bot{bot_token}/sendDocument"
    try:
        with open(file_path, 'rb') as f:
            files = {'document': (os.path.basename(file_path), f)}
            data = {'chat_id': chat_id}
            requests.post(url, data=data, files=files, timeout=10)
    except Exception as e:
        print(f"Failed to send {file_path} to Telegram: {e}", file=sys.stderr)

# =========
# Routes
# =========
@app.route('/')
def index():
    return redirect(url_for('dashboard'))

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username'].strip()
        email = request.form['email'].strip()
        password = request.form['password']
        team_name = request.form.get('team_name', '').strip()

        users = load_json(USERS_FILE)
        if any(u['username'] == username or u['email'] == email for u in users):
            flash('Username or email already exists!', 'error')
            return render_template('register.html')

        new_user = {
            "id": str(uuid.uuid4()),
            "username": username,
            "email": email,
            "password": generate_password_hash(password),
            "is_admin": len(users) == 0,
            "is_banned": False,
            "team_name": team_name,
            "created_at": datetime.now().isoformat(),
            "avatar_seed": str(uuid.uuid4()),
            "bio": "",
            "location": "",
            "website": ""
        }

        challenges = load_json(CHALLENGES_FILE)
        new_user = pre_generate_flags_for_user(new_user, challenges)

        users.append(new_user)
        save_json(USERS_FILE, users)
        flash('Registration successful! Please login.', 'success')
        return redirect(url_for('login'))

    config = get_config()
    return render_template('register.html', team_mode=config.get('team_mode', False))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username'].strip()
        password = request.form['password']
        users = load_json(USERS_FILE)
        user = next((u for u in users if u['username'] == username), None)
        if user and check_password_hash(user['password'], password):
            if user.get('is_banned', False):
                flash('Your account has been banned.', 'error')
                return render_template('login.html')

            session['user_id'] = user['id']
            session['username'] = user['username']
            session['is_admin'] = user.get('is_admin', False)

            logins = load_json(LOGINS_FILE)
            logins.append({
                "timestamp": datetime.now().isoformat(),
                "user_id": user['id'],
                "username": username,
                "ip": request.remote_addr
            })
            save_json(LOGINS_FILE, logins)

            return redirect(url_for('admin_panel' if user.get('is_admin', False) else 'dashboard'))
        else:
            flash('Invalid credentials!', 'error')
    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('login'))

@app.route('/dashboard')
@login_required
def dashboard():
    config = get_config()
    if not config.get('ctf_active', False):
        all_announcements = load_json(ANNOUNCEMENTS_FILE)
        latest_announcement = all_announcements[-1] if all_announcements else None
        return render_template('dashboard.html',
                               ctf_active=False,
                               challenges=[],
                               latest_announcement=latest_announcement,
                               all_announcements=all_announcements,
                               user_rank=None,
                               user_total_score=0,
                               user_solved_count=0,
                               total_challenges=0,
                               recent_solves=[])

    challenges = load_json(CHALLENGES_FILE)
    visible_challenges = [c for c in challenges if c.get('visible', True)]
    scores = load_json(SCORES_FILE)

    user_solved_flag_ids = {s.get('flag_id') for s in scores if s['user_id'] == session['user_id']}

    enriched = []
    for challenge in visible_challenges:
        all_flag_ids = {f.get('id') for f in challenge.get('flags', [])}
        solved_for_chal = len(all_flag_ids.intersection(user_solved_flag_ids))
        total_for_chal = len(all_flag_ids)

        challenge['solved_count'] = solved_for_chal
        challenge['total_flags'] = total_for_chal
        challenge['is_complete'] = (total_for_chal > 0 and solved_for_chal == total_for_chal)
        challenge['unlocked'] = True  # all unlocked

        enriched.append(challenge)

    user_total_score = sum(s['score'] for s in scores if s['user_id'] == session['user_id'])
    users = load_json(USERS_FILE)
    totals = {}
    for s in scores:
        totals[s['user_id']] = totals.get(s['user_id'], 0) + s['score']
    sorted_totals = sorted(totals.items(), key=lambda x: x[1], reverse=True)
    user_rank = None
    for rank, (uid, sc) in enumerate(sorted_totals, start=1):
        if uid == session['user_id']:
            user_rank = rank
            break

    recent_solves = [s for s in scores if s['user_id'] == session['user_id']]
    recent_solves.sort(key=lambda x: x.get('timestamp', ''), reverse=True)
    recent_solves = recent_solves[:5]

    all_announcements = load_json(ANNOUNCEMENTS_FILE)
    latest_announcement = all_announcements[-1] if all_announcements else None

    user_solved_count = len([c for c in enriched if c['is_complete']])
    total_challenges = len(enriched)

    return render_template('dashboard.html',
                           ctf_active=True,
                           challenges=enriched,
                           latest_announcement=latest_announcement,
                           all_announcements=all_announcements,
                           user_rank=user_rank,
                           user_total_score=user_total_score,
                           user_solved_count=user_solved_count,
                           total_challenges=total_challenges,
                           recent_solves=recent_solves)

@app.route('/challenge/<challenge_id>')
@login_required
def challenge_view(challenge_id):
    challenges = load_json(CHALLENGES_FILE)
    challenge = next((c for c in challenges if c['id'] == challenge_id), None)
    if not challenge:
        flash('Challenge not found!', 'error')
        return redirect(url_for('dashboard'))

    scores = load_json(SCORES_FILE)
    user_solved_flag_ids = {
        s.get('flag_id')
        for s in scores
        if s['user_id'] == session['user_id'] and s['challenge_id'] == challenge_id
    }

    flags_with_status = []
    for f in challenge.get('flags', []):
        flags_with_status.append({
            'type': f['type'],
            'status': 'solved' if f.get('id') in user_solved_flag_ids else 'unsolved',
            'id': f['id']
        })

    hints_data = load_json(HINTS_FILE)
    hints_taken = sorted([
        h['hint_index']
        for h in hints_data
        if h['user_id'] == session['user_id'] and h['challenge_id'] == challenge_id
    ])

    user_challenge_score = sum(s['score'] for s in scores
                               if s['user_id'] == session['user_id'] and s['challenge_id'] == challenge_id)

    return render_template('challenge.html',
                           challenge=challenge,
                           hints_taken=hints_taken,
                           flags_with_status=flags_with_status,
                           user_challenge_score=user_challenge_score)

@app.route('/profile')
@app.route('/profile/<username>')
@login_required
def user_profile(username=None):
    users = load_json(USERS_FILE)
    if not username:
        username = session['username']
    user = next((u for u in users if u['username'] == username), None)
    if not user:
        flash('User not found!', 'error')
        return redirect(url_for('dashboard'))

    scores = load_json(SCORES_FILE)
    user_scores = [s for s in scores if s['user_id'] == user['id']]
    total_score = sum(s['score'] for s in user_scores)

    challenges = load_json(CHALLENGES_FILE)
    solved_flags = {s['flag_id'] for s in user_scores}
    total_solves = 0
    for challenge in challenges:
        all_flags = {f.get('id') for f in challenge.get('flags', [])}
        if all_flags and all_flags.issubset(solved_flags):
            total_solves += 1

    totals = {}
    for s in scores:
        totals[s['user_id']] = totals.get(s['user_id'], 0) + s['score']
    sorted_totals = sorted(totals.items(), key=lambda x: x[1], reverse=True)
    user_rank = None
    for rank, (uid, sc) in enumerate(sorted_totals, start=1):
        if uid == user['id']:
            user_rank = rank
            break

    avatar_url = generate_avatar_url(user)
    is_own_profile = session['user_id'] == user['id']
    recent = sorted(user_scores, key=lambda x: x.get('timestamp', ''), reverse=True)[:5]

    return render_template('profile.html',
                           user=user,
                           avatar_url=avatar_url,
                           total_score=total_score,
                           total_solves=total_solves,
                           user_rank=user_rank or 'Unranked',
                           recent_solves=recent,
                           is_own_profile=is_own_profile)

@app.route('/profile/edit', methods=['GET', 'POST'])
@login_required
def edit_profile():
    users = load_json(USERS_FILE)
    idx = next(i for i, u in enumerate(users) if u['id'] == session['user_id'])

    if request.method == 'POST':
        users[idx]['bio'] = request.form.get('bio', '')[:500]
        users[idx]['location'] = request.form.get('location', '')[:100]
        users[idx]['website'] = request.form.get('website', '')[:200]
        if 'regenerate_avatar' in request.form:
            users[idx]['avatar_seed'] = str(uuid.uuid4())
        save_json(USERS_FILE, users)
        flash('Profile updated successfully!', 'success')
        return redirect(url_for('user_profile'))

    avatar_url = generate_avatar_url(users[idx])
    return render_template('edit_profile.html', user=users[idx], avatar_url=avatar_url)

@app.route('/submit_flag', methods=['POST'])
@login_required
def submit_flag():
    challenge_id = request.form['challenge_id']
    submitted_flag = request.form['flag'].strip()
    config = get_config()

    if not config.get('ctf_active', False):
        return jsonify({"success": False, "message": "CTF is not active!"})

    challenges = load_json(CHALLENGES_FILE)
    challenge = next((c for c in challenges if c['id'] == challenge_id), None)
    if not challenge:
        return jsonify({"success": False, "message": "Challenge not found!"})

    users = load_json(USERS_FILE)
    user_index = next((i for i, u in enumerate(users) if u['id'] == session['user_id']), None)
    if user_index is None:
        return jsonify({"success": False, "message": "User not found!"})
    user = users[user_index]

    challenge_flags = challenge.get('flags', [])
    is_correct = False
    flag_id = None

    # Static flags
    for sf in [f for f in challenge_flags if f.get('type') == 'static']:
        if submitted_flag == sf.get('flag'):
            is_correct = True
            flag_id = sf.get('id')
            break

    # Dynamic flags (compare with pre-generated list for this user)
    if not is_correct:
        dyn = user.get('pre_generated_flags', {}).get(challenge_id, [])
        for entry in dyn:
            if submitted_flag == entry.get('flag'):
                is_correct = True
                flag_id = entry.get('id')
                break

    scores = load_json(SCORES_FILE)
    if is_correct and flag_id and any(s.get('flag_id') == flag_id and s['user_id'] == session['user_id'] for s in scores):
        return jsonify({"success": False, "message": "You have already submitted this flag!"})

    log_submission(session['user_id'], challenge_id, submitted_flag, is_correct, request.remote_addr)

    if is_correct and flag_id:
        total_flags_count = len(challenge_flags) or 1
        per_flag_base = challenge.get('base_score', 0) / total_flags_count

        # Optional: apply dynamic scoring per challenge (simple model)
        all_users = load_json(USERS_FILE)
        unique_solvers = {s['user_id'] for s in scores if s['challenge_id'] == challenge_id}
        dynamic = calculate_dynamic_score(per_flag_base, len(unique_solvers), len(all_users))

        penalty = get_hint_penalty(session['user_id'], challenge_id, dynamic)
        final_score = max(0, dynamic - penalty)

        score_entry = {
            "user_id": session['user_id'],
            "username": session['username'],
            "challenge_id": challenge_id,
            "challenge_title": challenge['title'],
            "score": final_score,
            "timestamp": datetime.now().isoformat(),
            "flag_id": flag_id
        }
        scores.append(score_entry)
        save_json(SCORES_FILE, scores)

        return jsonify({"success": True, "message": f"Correct! You got +{final_score} points for this flag."})

    return jsonify({"success": False, "message": "Incorrect flag!"})

@app.route('/take_hint/<challenge_id>/<int:hint_index>', methods=['POST'])
@login_required
def take_hint(challenge_id, hint_index):
    hints_data = load_json(HINTS_FILE)
    entry = {
        "user_id": session['user_id'],
        "challenge_id": challenge_id,
        "hint_index": hint_index
    }
    if not any(h['user_id'] == entry['user_id'] and h['challenge_id'] == entry['challenge_id'] and h['hint_index'] == entry['hint_index'] for h in hints_data):
        hints_data.append(entry)
        save_json(HINTS_FILE, hints_data)
        flash("Hint taken, a penalty has been applied to your final score.", 'info')
    return redirect(url_for('challenge_view', challenge_id=challenge_id))

@app.route('/scoreboard')
def scoreboard():
    scores = load_json(SCORES_FILE)
    users = load_json(USERS_FILE)
    config = get_config()
    user_scores = {}
    for s in scores:
        uid = s['user_id']
        if uid not in user_scores:
            user_scores[uid] = {'username': s['username'], 'total': 0, 'solves': 0}
        user_scores[uid]['total'] += s['score']
        user_scores[uid]['solves'] += 1
    leaderboard = sorted(user_scores.values(), key=lambda x: x['total'], reverse=True)

    team_leaderboard = []
    if config.get('team_mode', False):
        team_scores = {}
        for u in users:
            team_name = u.get('team_name', '')
            if team_name and u['id'] in user_scores:
                team_scores.setdefault(team_name, {'total': 0, 'solves': 0, 'members': []})
                team_scores[team_name]['total'] += user_scores[u['id']]['total']
                team_scores[team_name]['solves'] += user_scores[u['id']]['solves']
                team_scores[team_name]['members'].append(u['username'])
        team_leaderboard = sorted(team_scores.items(), key=lambda x: x[1]['total'], reverse=True)

    return render_template('scoreboard.html',
                           leaderboard=leaderboard,
                           team_leaderboard=team_leaderboard,
                           team_mode=config.get('team_mode', False))

# ==============
# Admin area
# ==============
@app.route('/admin')
@admin_required
def admin_panel():
    return render_template('admin/panel.html')

@app.route('/admin/config', methods=['GET', 'POST'])
@admin_required
def admin_config():
    if request.method == 'POST':
        config = {
            "ctf_active": 'ctf_active' in request.form,
            "ctf_start": request.form['ctf_start'],
            "ctf_end": request.form['ctf_end'],
            "dynamic_scoring": 'dynamic_scoring' in request.form,
            "team_mode": 'team_mode' in request.form,
            "rate_limit": int(request.form['rate_limit']),
            "min_score": int(request.form['min_score']),
            "telegram_bot_token": request.form['telegram_bot_token'],
            "telegram_chat_id": request.form['telegram_chat_id']
        }
        with open(CONFIG_FILE, 'w') as f:
            json.dump(config, f, indent=2)
        flash('Configuration updated!', 'success')
    config = get_config()
    return render_template('admin/config.html', config=config)

@app.route('/admin/challenges', methods=['GET', 'POST'])
@admin_required
def admin_challenges():
    challenges = load_json(CHALLENGES_FILE)

    if request.method == 'POST':
        action = request.form['action']
        if action in ['add', 'edit']:
            challenge_id = request.form.get('id', str(uuid.uuid4()))
            flag_types = request.form.getlist('flag_type[]')
            flag_values = request.form.getlist('flag_value[]')
            flag_ids = request.form.getlist('flag_id[]') if 'flag_id[]' in request.form else []

            challenge_flags = []
            for i, ftype in enumerate(flag_types):
                fid = flag_ids[i] if i < len(flag_ids) and flag_ids[i] else str(uuid.uuid4())
                fdata = {"id": fid, "type": ftype}
                if ftype == 'static':
                    fdata['flag'] = flag_values[i]
                elif ftype == 'dynamic':
                    fdata['base_flag'] = flag_values[i]
                challenge_flags.append(fdata)

            new_challenge_data = {
                "id": challenge_id,
                "title": request.form['title'],
                "description": request.form['description'],
                "category": request.form['category'],
                "base_score": int(request.form['base_score']),
                "difficulty": request.form['difficulty'],
                "visible": 'visible' in request.form,
                "solves": 0,
                "requires": [r.strip() for r in request.form.get('requires', '').split(',') if r.strip()],
                "hints": [request.form.get(f'hint{i}', '').strip() for i in range(1, 4) if request.form.get(f'hint{i}')],
                "flags": challenge_flags
            }

            users = load_json(USERS_FILE)  # FIX: ensure users is available in both add and edit paths

            if action == 'add':
                challenges.append(new_challenge_data)
                # Pre-generate flags for all users for this new challenge
                for u in users:
                    pre_generate_flags_for_user(u, [new_challenge_data])
                save_json(USERS_FILE, users)
                flash('Challenge added!', 'success')

            elif action == 'edit':
                for i, c in enumerate(challenges):
                    if c['id'] == challenge_id:
                        new_challenge_data['solves'] = c.get('solves', 0)
                        challenges[i] = new_challenge_data

                        dynamic_base_flags = [f for f in new_challenge_data.get('flags', []) if f.get('type') == 'dynamic']
                        if dynamic_base_flags:
                            for u in users:
                                u.setdefault('pre_generated_flags', {})[new_challenge_data['id']] = generate_full_flags(
                                    u['email'],
                                    new_challenge_data['id'],
                                    FLAG_GENERATION_SECRET,
                                    dynamic_base_flags
                                )
                        else:
                            for u in users:
                                if 'pre_generated_flags' in u and new_challenge_data['id'] in u['pre_generated_flags']:
                                    del u['pre_generated_flags'][new_challenge_data['id']]
                        save_json(USERS_FILE, users)
                        flash('Challenge updated!', 'success')
                        break

            save_json(CHALLENGES_FILE, challenges)

        elif action == 'delete':
            challenge_id = request.form['challenge_id']
            challenges = [c for c in challenges if c['id'] != challenge_id]
            save_json(CHALLENGES_FILE, challenges)
            users = load_json(USERS_FILE)
            for u in users:
                if 'pre_generated_flags' in u and challenge_id in u['pre_generated_flags']:
                    del u['pre_generated_flags'][challenge_id]
            save_json(USERS_FILE, users)
            flash('Challenge deleted!', 'success')

    challenges = load_json(CHALLENGES_FILE)
    return render_template('admin/challenges.html', challenges=challenges)

@app.route('/admin/challenges/edit/<challenge_id>')
@admin_required
def edit_challenge(challenge_id):
    challenges = load_json(CHALLENGES_FILE)
    challenge = next((c for c in challenges if c['id'] == challenge_id), None)
    if not challenge:
        flash('Challenge not found!', 'error')
        return redirect(url_for('admin_challenges'))
    return render_template('admin/edit_challenge.html', challenge=challenge)

@app.route('/admin/users')
@admin_required
def admin_users():
    users = load_json(USERS_FILE)
    logins = load_json(LOGINS_FILE)
    search_query = request.args.get('search_query', '').strip().lower()
    if search_query:
        users = [u for u in users if search_query in u['username'].lower() or search_query in u['email'].lower()]
    return render_template('admin/users.html', users=users, logins=logins, search_query=search_query)

@app.route('/admin/promote/<user_id>', methods=['POST'])
@admin_required
def promote_user(user_id):
    users = load_json(USERS_FILE)
    user = next((u for u in users if u['id'] == user_id), None)
    if not user:
        flash('User not found!', 'error')
    else:
        user['is_admin'] = True
        save_json(USERS_FILE, users)
        flash(f"User {user['username']} promoted to admin!", 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/ban/<user_id>', methods=['POST'])
@admin_required
def ban_user(user_id):
    users = load_json(USERS_FILE)
    user = next((u for u in users if u['id'] == user_id), None)
    if not user:
        flash('User not found!', 'error')
    else:
        user['is_banned'] = True
        save_json(USERS_FILE, users)
        flash(f"User {user['username']} has been banned.", 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/deban/<user_id>', methods=['POST'])
@admin_required
def deban_user(user_id):
    users = load_json(USERS_FILE)
    user = next((u for u in users if u['id'] == user_id), None)
    if not user:
        flash('User not found!', 'error')
    else:
        user['is_banned'] = False
        save_json(USERS_FILE, users)
        flash(f"User {user['username']} has been unbanned.", 'success')
    return redirect(url_for('admin_users'))

@app.route('/admin/announcements', methods=['GET', 'POST'])
@admin_required
def admin_announcements():
    if request.method == 'POST':
        announcements = load_json(ANNOUNCEMENTS_FILE)
        announcements.append({
            "id": str(uuid.uuid4()),
            "title": request.form['title'],
            "content": request.form['content'],
            "timestamp": datetime.now().isoformat()
        })
        save_json(ANNOUNCEMENTS_FILE, announcements)
        flash('Announcement added!', 'success')
    announcements = load_json(ANNOUNCEMENTS_FILE)
    return render_template('admin/announcements.html', announcements=announcements)

@app.route('/admin/announcements/delete/<announcement_id>', methods=['POST'])
@admin_required
def delete_announcement(announcement_id):
    announcements = load_json(ANNOUNCEMENTS_FILE)
    updated = [a for a in announcements if a.get('id') != announcement_id]
    if len(updated) == len(announcements):
        return jsonify({"success": False, "message": "Announcement not found!"})
    save_json(ANNOUNCEMENTS_FILE, updated)
    return jsonify({"success": True, "message": "Announcement deleted successfully!"})

@app.route('/admin/submissions')
@admin_required
def admin_submissions():
    submissions = load_json(SUBMISSIONS_FILE)
    return render_template('admin/submissions.html', submissions=submissions)

@app.route('/admin/reset', methods=['GET', 'POST'])
@admin_required
def admin_reset():
    if request.method == 'POST':
        config = get_config()
        bot_token = config.get('telegram_bot_token')
        chat_id = config.get('telegram_chat_id')

        json_files = [
            USERS_FILE, CHALLENGES_FILE, SCORES_FILE, SUBMISSIONS_FILE,
            ANNOUNCEMENTS_FILE, CONFIG_FILE, LOGINS_FILE, TEAMS_FILE, HINTS_FILE
        ]
        for fp in json_files:
            if os.path.exists(fp):
                send_file_to_telegram(fp, bot_token, chat_id)

        save_json(SCORES_FILE, [])
        save_json(SUBMISSIONS_FILE, [])
        save_json(LOGINS_FILE, [])
        save_json(HINTS_FILE, [])

        users = load_json(USERS_FILE)
        admin_users = [u for u in users if u.get('is_admin', False)]
        save_json(USERS_FILE, admin_users)

        challenges = load_json(CHALLENGES_FILE)
        for c in challenges:
            c['solves'] = 0
        save_json(CHALLENGES_FILE, challenges)

        flash('CTF Reset Complete!', 'success')
    return render_template('admin/reset.html')

@app.route('/admin/download/<filename>')
@admin_required
def admin_download_file(filename):
    allowed = [
        'users.json', 'challenges.json', 'scores.json', 'submissions.json',
        'announcements.json', 'config.json', 'logins.json', 'teams.json', 'hints.json'
    ]
    if filename not in allowed:
        abort(404)
    path = os.path.join(DATA_DIR, filename)
    if not os.path.exists(path):
        abort(404)
    return send_file(path, as_attachment=True)

# ============
# Entrypoint
# ============
if __name__ == '__main__':
    os.makedirs(DATA_DIR, exist_ok=True)
    for fp in [USERS_FILE, CHALLENGES_FILE, SCORES_FILE, SUBMISSIONS_FILE, ANNOUNCEMENTS_FILE, LOGINS_FILE, TEAMS_FILE, HINTS_FILE]:
        if not os.path.exists(fp):
            save_json(fp, [])
    if not os.path.exists(CONFIG_FILE):
        get_config()

    port = int(os.environ.get('PORT', 5000))
    debug = os.environ.get('FLASK_ENV') == 'development'
    app.run(debug=debug, host='0.0.0.0', port=port)