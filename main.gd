extends Node2D
## سه‌توپ — بازی آرکید دونفره با Godot 4.7

enum GameState { MENU, TURN_SETUP, WAITING_FOR_INPUT, BALLS_MOVING, TRANSITION, MATCH_OVER, PAUSED }
enum ShotKind { NONE, PASS, GOAL, FOUL }

# ---------------------------------------------------------------- پیکربندی
const TABLE_RECT := Rect2(60, 218, 960, 1542)
const WALL_THICKNESS := 24.0
const GOAL_RECT := Rect2(390, 140, 300, 78)
const BALL_RADIUS := 36.0
const MAX_DRAG_DIST := 320.0
const MIN_SHOT_DRAG_DIST := 24.0
const IMPULSE_MULTIPLIER := 10.0
const STOP_SPEED_THRESHOLD := 12.0
const LINEAR_DAMP := 2.0
const CUP_SIZES := [4, 8, 16, 32]
const NATIONAL_CUP_SIZES := [4, 8, 16, 32, 48]
const DEFAULT_WINNING_SCORE := 3
const MIN_WINNING_SCORE := 1
const MAX_WINNING_SCORE := 15
const DAILY_MOVES_PER_TURN := 3
const DAILY_WINNING_SCORE := 1
const DAILY_SURFACE_INDEX := 3
const DAILY_AI_DIFFICULTY := 2
const DEFAULT_MOVES_PER_TURN := 3
const MIN_MOVES_PER_TURN := 2
const MAX_MOVES_PER_TURN := 9
const SURFACE_IDS := ["grass", "indoor", "asphalt", "table", "glass", "rug", "carpet"]
const SURFACE_NAMES := ["چمن", "سالن فوتسال", "آسفالت", "میز چوبی", "شیشه", "فرش", "موکت"]
const SURFACE_DAMPING := [2.55, 1.75, 2.05, 2.0, 1.35, 3.25, 2.85]
const NATIONAL_TEAMS := [
	"ایران", "ژاپن", "کرهٔ جنوبی", "استرالیا", "عربستان", "قطر", "عراق", "امارات", "ازبکستان", "چین", "اندونزی", "تایلند", "ویتنام",
	"فرانسه", "اسپانیا", "آلمان", "انگلیس", "پرتغال", "هلند", "ایتالیا", "بلژیک", "کرواسی", "دانمارک", "سوئیس", "اتریش", "لهستان",
	"ترکیه", "اوکراین", "سوئد", "نروژ", "اسکاتلند", "ولز", "صربستان", "چک", "یونان",
	"برزیل", "آرژانتین", "اروگوئه", "کلمبیا", "شیلی", "اکوادور", "پرو", "پاراگوئه",
	"مراکش", "سنگال", "مصر", "نیجریه", "غنا", "الجزایر", "تونس", "ساحل عاج", "کامرون", "آفریقای جنوبی",
	"آمریکا", "مکزیک", "کانادا", "کاستاریکا"
]
const NATIONAL_FLAG_EMOJI := {
	"ایران": "🇮🇷", "ژاپن": "🇯🇵", "کرهٔ جنوبی": "🇰🇷", "استرالیا": "🇦🇺", "عربستان": "🇸🇦", "قطر": "🇶🇦", "عراق": "🇮🇶", "امارات": "🇦🇪", "ازبکستان": "🇺🇿", "چین": "🇨🇳", "اندونزی": "🇮🇩", "تایلند": "🇹🇭", "ویتنام": "🇻🇳",
	"فرانسه": "🇫🇷", "اسپانیا": "🇪🇸", "آلمان": "🇩🇪", "انگلیس": "🇬🇧", "پرتغال": "🇵🇹", "هلند": "🇳🇱", "ایتالیا": "🇮🇹", "بلژیک": "🇧🇪", "کرواسی": "🇭🇷", "دانمارک": "🇩🇰", "سوئیس": "🇨🇭", "اتریش": "🇦🇹", "لهستان": "🇵🇱",
	"ترکیه": "🇹🇷", "اوکراین": "🇺🇦", "سوئد": "🇸🇪", "نروژ": "🇳🇴", "اسکاتلند": "🇬🇧", "ولز": "🇬🇧", "صربستان": "🇷🇸", "چک": "🇨🇿", "یونان": "🇬🇷",
	"برزیل": "🇧🇷", "آرژانتین": "🇦🇷", "اروگوئه": "🇺🇾", "کلمبیا": "🇨🇴", "شیلی": "🇨🇱", "اکوادور": "🇪🇨", "پرو": "🇵🇪", "پاراگوئه": "🇵🇾",
	"مراکش": "🇲🇦", "سنگال": "🇸🇳", "مصر": "🇪🇬", "نیجریه": "🇳🇬", "غنا": "🇬🇭", "الجزایر": "🇩🇿", "تونس": "🇹🇳", "ساحل عاج": "🇨🇮", "کامرون": "🇨🇲", "آفریقای جنوبی": "🇿🇦",
	"آمریکا": "🇺🇸", "مکزیک": "🇲🇽", "کانادا": "🇨🇦", "کاستاریکا": "🇨🇷"
}
const CLUB_TEAMS := [
	"استقلال", "پرسپولیس", "تراکتور", "سپاهان",
	"آرسنال", "چلسی", "لیورپول", "منچسترسیتی", "منچستریونایتد", "تاتنهام", "نیوکاسل یونایتد", "استون ویلا", "اورتون",
	"بارسلونا", "رئال مادرید", "اتلتیکو مادرید", "سویا", "رئال سوسیداد", "اتلتیک بیلبائو", "رئال بتیس", "والنسیا",
	"یوونتوس", "اینترمیلان", "آث میلان", "ناپولی", "آ اس رم", "آتالانتا", "لاتزیو",
	"بایرن مونیخ", "بروسیا دورتموند", "بایر لورکوزن", "لایپزیگ", "پاری‌سن‌ژرمن", "مارسی", "لیون", "موناکو", "لیل", "آژاکس", "پی‌اس‌وی آیندهوون", "فاینورد",
	"بنفیکا", "پورتو", "اسپورتینگ", "گالاتاسرای", "فنرباغچه", "سلتیک", "النصر", "اینتر میامی"
]
const CLUB_LOGO_ASSETS := {
	"پرسپولیس": "persepolis.png", "استقلال": "esteghlal.png", "تراکتور": "tractor.png", "سپاهان": "sepahan.png",
	"نیوکاسل یونایتد": "newcastle.png", "استون ویلا": "aston-villa.png", "اورتون": "everton.png",
	"سویا": "sevilla.png", "رئال سوسیداد": "real-sociedad.png", "اتلتیک بیلبائو": "athletic-club.png", "رئال بتیس": "real-betis.png", "والنسیا": "valencia.png",
	"آتالانتا": "atalanta.png", "لاتزیو": "lazio.png", "فاینورد": "feyenoord.png", "موناکو": "monaco.png", "لیل": "lille.png",
	"آرسنال": "arsenal.png", "چلسی": "chelsea.png", "لیورپول": "liverpool.png", "منچسترسیتی": "manchester-city.png", "منچستریونایتد": "manchester-united.png", "تاتنهام": "tottenham.png",
	"بارسلونا": "barcelona.png", "رئال مادرید": "real-madrid.png", "اتلتیکو مادرید": "atletico-madrid.png",
	"یوونتوس": "juventus.png", "اینترمیلان": "inter.png", "آث میلان": "milan.png", "ناپولی": "napoli.png", "آ اس رم": "roma.png",
	"بایرن مونیخ": "bayern-munich.png", "بروسیا دورتموند": "borussia-dortmund.png", "بایر لورکوزن": "bayer-leverkusen.png", "لایپزیگ": "rb-leipzig.png",
	"پاری‌سن‌ژرمن": "paris-saint-germain.png", "مارسی": "marseille.png", "لیون": "lyon.png", "آژاکس": "ajax.png", "پی‌اس‌وی آیندهوون": "psv.png",
	"بنفیکا": "benfica.png", "پورتو": "porto.png", "اسپورتینگ": "sporting-cp.png", "گالاتاسرای": "galatasaray.png", "فنرباغچه": "fenerbahce.png",
	"سلتیک": "celtic.png", "النصر": "al-nassr.png", "اینتر میامی": "inter-miami.png"
}
const NATIONAL_LOGO_ASSETS := {
	"ایران": "iran.png",
	"ژاپن": "japan.png",
	"کرهٔ جنوبی": "south-korea.png",
	"استرالیا": "australia.png",
	"عربستان": "saudi-arabia.png",
	"قطر": "qatar.png",
	"عراق": "iraq.png",
	"ازبکستان": "uzbekistan.png",
	"چین": "china.png",
	"اندونزی": "indonesia.png",
	"تایلند": "thailand.png",
	"ویتنام": "vietnam.png",
	"فرانسه": "france.png",
	"اسپانیا": "spain.png",
	"آلمان": "germany.png",
	"انگلیس": "england.png",
	"پرتغال": "portugal.png",
	"هلند": "dutch.png",
	"ایتالیا": "italy.png",
	"بلژیک": "belgium.png",
	"کرواسی": "croatia.png",
	"دانمارک": "denmark.png",
	"سوئیس": "switzerland.png",
	"اتریش": "austria.png",
	"لهستان": "poland.png",
	"ترکیه": "turkey.png",
	"اوکراین": "ukraine.png",
	"سوئد": "sweden.png",
	"نروژ": "norway.png",
	"اسکاتلند": "scotland.png",
	"ولز": "wales.png",
	"صربستان": "serbia.png",
	"چک": "czech-republic.png",
	"یونان": "greece.png",
	"برزیل": "brazil.png",
	"آرژانتین": "argentina.png",
	"اروگوئه": "uruguay.png",
	"کلمبیا": "colombia.png",
	"شیلی": "chile.png",
	"اکوادور": "ecuador.png",
	"پرو": "peru.png",
	"پاراگوئه": "paraguay.png",
	"مراکش": "morocco.png",
	"سنگال": "senegal.png",
	"مصر": "egypt.png",
	"نیجریه": "nigeria.png",
	"غنا": "ghana.png",
	"الجزایر": "algeria.png",
	"تونس": "tunisia.png",
	"ساحل عاج": "cote-d-ivoire.png",
	"کامرون": "cameroon.png",
	"آفریقای جنوبی": "south-africa.png",
	"آمریکا": "usa.png",
	"مکزیک": "mexico.png",
	"کانادا": "canada.png",
	"کاستاریکا": "costa-rica.png",
}

const MIX_RATE := 22050.0
## اندازهٔ طراحی صحنه (مستقل از اندازهٔ پنجره)
const DESIGN_SIZE := Vector2(1080, 1920)

## خط هجوم: اگر توپ پس از عبور از این خط متوقف شود، مسیر دروازه آزاد می‌شود.
## تعادل با جستجوی عددی روی ۲۱۶۰ شوت تنظیم شده (نه حدس):
##   حداکثر مسافت یک شوت = 320×10 / 2.0 = ۱۶۰۰px
##   خط روی ۴۶٫۵٪ میز است (نسبت ۰٫۴۶۵)؛ از شروع توپ‌ها حدود ۴۵۶px فاصله دارد.
##   با برد ۱۶۰۰px هنوز می‌توان با یک شوت پاس داد و دروازه را باز کرد.
##   تا دهانهٔ دروازه نیز مسیر شوت طلایی در دسترس می‌ماند.
##   با این تنظیم بخشی از فضای شوت‌های ممکن «طلایی» است؛ در عمل چون بازیکن
##   خط شکاف را می‌بیند، نرخ موفقیت واقعی به‌مراتب بالاتر است.
const ATTACK_LINE_RATIO := 0.465
const USER_SETTINGS_PATH := "user://se_toop_settings.cfg"

# ---------------------------------------------------------------- وضعیت
var state: GameState = GameState.WAITING_FOR_INPUT
var state_before_pause: GameState = GameState.WAITING_FOR_INPUT
var balls: Array[RigidBody2D] = []
var ball_visuals: Array[Node2D] = []
var ball_crease_lines: Array[Line2D] = []
var ball_team_marks: Array[Label] = []
var ball_team_crests: Array[Polygon2D] = []
var ball_team_logo_sprites: Array[Sprite2D] = []
var ball_crest_accents: Array[Polygon2D] = []
var active_ball: RigidBody2D = null
var other_balls: Array[RigidBody2D] = []
var prev_active_pos := Vector2.ZERO
var shot_origin := Vector2.ZERO

var is_dragging := false
var drag_current_pos := Vector2.ZERO
var drag_start_pos := Vector2.ZERO
var pro_touch_pressure_min := 1.0
var pro_touch_pressure_max := 0.0
var pro_touch_pressure_samples := 0
var pro_peak_flick_speed := 0.0
var pro_last_sample_pos := Vector2.ZERO
var pro_last_sample_time_usec := 0
var drag_ball: RigidBody2D = null

var current_player := 1
var scores: Array[int] = [0, 0]
var moves_per_turn := DEFAULT_MOVES_PER_TURN
var configured_moves := DEFAULT_MOVES_PER_TURN
var moves_left := DEFAULT_MOVES_PER_TURN
var winning_score := DEFAULT_WINNING_SCORE
var professional_mode := false
var selected_surface := 3
var tournament_kind := 0
var tournament_team_indices := [0, 1, 2, 3]
var tournament_human_players := 1
var tournament_human_teams: Array[String] = []
var tournament_round_winners: Array[String] = []
var tournament_pair_index := 0
var tournament_current_teams: Array[String] = []
var tournament_mode := false
var tournament_wins := [0, 0]
var tournament_match := 1
var tournament_size := 4
var tournament_round := 1
var tournament_remaining: Array[String] = []
var tournament_entrants: Array[String] = []
var tournament_opponent := ""
var tournament_champion := ""
var tournament_log: Array[String] = []
var tournament_results: Array[Dictionary] = []
var tournament_awaiting_round_advance := false
var cup_intermission := false
var cup_intermission_action := ""
var tournament_saved_available := false
var tournament_resume_pending := false
var tournament_resume_scores: Array[int] = [0, 0]
var vs_ai := false
var ai_difficulty := 2
var ai_turn_pending := false
var selected_net_style := 0
var selected_menu_page := 0
var daily_challenge := false
var practice_mode := false
var practice_pass_done := false
var practice_gate_done := false
var practice_step := 0
var practice_completed := false
var theme_index := 0
var daily_seed := 0
var daily_challenge_date := ""
var daily_saved_settings: Dictionary = {}
var settings_daily_won_date := ""
var tutorial_step := 0
var match_recorded := false
var stats := {"matches": 0, "wins": 0, "goals": 0, "pro_goals": 0, "cups": 0, "daily_wins": 0, "passes": 0}
var unlocked_achievements: Array[String] = []
var haptics_enabled := true
var reduced_motion := false
var colorblind_palette := false
var sfx_volume := 0.75

# ---------------------------------------------------------------- نودها
var main_camera: Camera2D
var shake_strength := 0.0
var camera_center := Vector2.ZERO

var aim_line: Line2D
var aim_tip: Polygon2D
var target_gate_line: Line2D
var goal_line: Line2D
var attack_line: Line2D
var attack_band: Polygon2D

var gate_left: AnimatableBody2D
var gate_right: AnimatableBody2D
var goal_backstop: AnimatableBody2D
var goal_backstop_shape: CollisionShape2D
var net_backstop_tween: Tween
var gate_led_left: ColorRect
var gate_led_right: ColorRect
var goal_back_panel: ColorRect
var goal_mesh_panel: ColorRect
var net_vertical_lines: Array[Line2D] = []
var net_horizontal_lines: Array[Line2D] = []
var net_diagonal_lines: Array[Line2D] = []
var paper_crease_lines: Array[Line2D] = []
var futsal_markings: Array[Line2D] = []
var gate_open := false
var gap_crossed := false
var shot_collided := false
var goal_pending := false
var shot_physics_frames := 0
var pass_line_a := Vector2.ZERO
var pass_line_b := Vector2.ZERO
var pass_line_valid := false
var gate_tween: Tween
var net_vibration_tween: Tween

var goal_particles: CPUParticles2D
var gate_particles: CPUParticles2D

var hud_root: Control
var top_bar: ColorRect
var menu_overlay: ColorRect
var menu_panel: Panel
var menu_row_panels: Array[Panel] = []
var surface_pattern_nodes: Array[ColorRect] = []
var table_surface: ColorRect
var score_card_p1: Panel
var score_card_p2: Panel
var top_info_card: Panel
var menu_kicker: Label
var menu_emblem: Label
var rank_label: Label
var quest_label: Label
var rank_progress: ProgressBar
var menu_accent: ColorRect
var tutorial_overlay: ColorRect
var tutorial_panel: Panel
var tutorial_title: Label
var tutorial_text: Label
var tutorial_guide_demo: Label
var tutorial_continue_button: Button
var pause_overlay: ColorRect
var pause_panel: Panel
var pause_title: Label
var bracket_scroll: ScrollContainer
var bracket_label: Label
var pause_resume_button: Button
var pause_menu_button: Button
var victory_overlay: ColorRect
var victory_panel: Panel
var victory_cup: Label
var victory_title: Label
var victory_summary: Label
var victory_replay_button: Button
var victory_menu_button: Button
var professional_button: Button
var surface_cycle_button: Button
var tournament_kind_button: Button
var tournament_team1_button: Button
var tournament_team2_button: Button
var tournament_start_button: Button
var tournament_size_button: Button
var tournament_human_count_button: Button
var tournament_team3_button: Button
var tournament_team4_button: Button
var vs_ai_button: Button
var ai_difficulty_button: Button
var net_style_button: Button
var haptics_button: Button
var reduced_motion_button: Button
var colorblind_button: Button
var daily_challenge_button: Button
var quick_game_button: Button
var practice_button: Button
var progress_label: Label
var achievement_label: Label
var sfx_volume_label: Label
var sound_test_button: Button
var tutorial_step_label: Label
var sfx_volume_slider: HSlider
var menu_tab_buttons: Array[Button] = []
var menu_title: Label
var menu_hint: Label
var move_count_label: Label
var moves_down_button: Button
var moves_up_button: Button
var score_target_label: Label
var score_down_button: Button
var score_up_button: Button
var exit_confirmation: ConfirmationDialog
var start_game_button: Button
var menu_button: Button
var p1_score_label: Label
var p2_score_label: Label
var p1_score_value: Label
var p2_score_value: Label
var turn_info_label: Label
var status_label: Label
var banner_label: Label
var goal_meter: ColorRect
var goal_meter_bg: ColorRect
var toast_label: Label

var audio_sfx: AudioStreamPlayer
var referee_whistle_player: AudioStreamPlayer
var referee_whistle_stream: AudioStream
var font_ready := false

# ---------------------------------------------------------------- چرخهٔ عمر
func _ready() -> void:
	randomize()
	_load_winning_score()
	_setup_camera()
	_setup_audio()
	_build_environment()
	_build_walls()
	_build_goal()
	_build_particles()
	_build_hud()
	_spawn_balls()
	call_deferred("_setup_font")
	call_deferred("_show_main_menu")

## ریشهٔ صحنه حرکت نمی‌کند (لرزش روی دوربین است) تا فیزیک دست‌نخورده بماند.
##
## اندازهٔ طراحی همیشه 1080×1920 است و بازی در جهت عمودی می‌ماند؛ دوربین هرگز
## برای حالت افقی نمی‌چرخد و فضای اضافهٔ ویوپورت با حاشیه حفظ می‌شود.
func _setup_camera() -> void:
	camera_center = DESIGN_SIZE * 0.5
	main_camera = Camera2D.new()
	main_camera.name = "ShakeCamera"
	main_camera.anchor_mode = Camera2D.ANCHOR_MODE_DRAG_CENTER
	main_camera.position = camera_center
	add_child(main_camera)
	main_camera.make_current()
	get_viewport().size_changed.connect(_refresh_layout)
	_refresh_layout()

## فونت پیش‌فرض Godot هیچ گلیف فارسی ندارد؛ بدون این، تمام HUD مربع خالی می‌شود.
func _setup_font() -> void:
	var sys_font := SystemFont.new()
	sys_font.font_names = PackedStringArray([
		"Vazirmatn", "Vazir", "IRANSans", "Sahel", "Shabnam",
		"Noto Naskh Arabic", "Noto Sans Arabic", "Arabic Typesetting",
		"Tahoma", "DejaVu Sans", "Segoe UI", "Arial", "Geeza Pro", "sans-serif"
	])
	sys_font.allow_system_fallback = true
	font_ready = true
	if not sys_font.has_char("س".unicode_at(0)):
		# هیچ فونت فارسی روی این سیستم پیدا نشد → پیام‌ها را به انگلیسی ببر
		font_ready = false
		_show_toast("Persian font not found - install Vazirmatn/Noto Naskh Arabic")
		return
	var labels: Array[Label] = [p1_score_label, p2_score_label, p1_score_value,
		p2_score_value, turn_info_label, status_label, banner_label, toast_label,
		menu_kicker, menu_title, menu_hint, menu_emblem, move_count_label,
		score_target_label, tutorial_title, tutorial_text, tutorial_guide_demo,
		victory_cup, victory_title, victory_summary, progress_label, achievement_label,
		rank_label, quest_label, sfx_volume_label, pause_title, bracket_label]
	for lbl in labels:
		if lbl != null:
			lbl.add_theme_font_override("font", sys_font)
	for team_mark in ball_team_marks:
		team_mark.add_theme_font_override("font", sys_font)
	menu_button.add_theme_font_override("font", sys_font)
	moves_down_button.add_theme_font_override("font", sys_font)
	moves_up_button.add_theme_font_override("font", sys_font)
	start_game_button.add_theme_font_override("font", sys_font)
	professional_button.add_theme_font_override("font", sys_font)
	for tab in menu_tab_buttons:
		tab.add_theme_font_override("font", sys_font)
	surface_cycle_button.add_theme_font_override("font", sys_font)
	net_style_button.add_theme_font_override("font", sys_font)
	vs_ai_button.add_theme_font_override("font", sys_font)
	ai_difficulty_button.add_theme_font_override("font", sys_font)
	tournament_kind_button.add_theme_font_override("font", sys_font)
	tournament_size_button.add_theme_font_override("font", sys_font)
	tournament_human_count_button.add_theme_font_override("font", sys_font)
	tournament_team1_button.add_theme_font_override("font", sys_font)
	tournament_team2_button.add_theme_font_override("font", sys_font)
	tournament_team3_button.add_theme_font_override("font", sys_font)
	tournament_team4_button.add_theme_font_override("font", sys_font)
	tournament_start_button.add_theme_font_override("font", sys_font)
	score_down_button.add_theme_font_override("font", sys_font)
	score_up_button.add_theme_font_override("font", sys_font)
	exit_confirmation.add_theme_font_override("font", sys_font)
	tutorial_continue_button.add_theme_font_override("font", sys_font)
	victory_replay_button.add_theme_font_override("font", sys_font)
	victory_menu_button.add_theme_font_override("font", sys_font)
	for button in [sound_test_button, haptics_button, reduced_motion_button, colorblind_button,
			daily_challenge_button, quick_game_button, practice_button, pause_resume_button, pause_menu_button]:
		if button != null:
			button.add_theme_font_override("font", sys_font)

func _setup_audio() -> void:
	audio_sfx = AudioStreamPlayer.new()
	audio_sfx.name = "SfxBus"
	add_child(audio_sfx)
	referee_whistle_player = AudioStreamPlayer.new()
	referee_whistle_player.name = "RefereeWhistle"
	referee_whistle_stream = load("res://preview/assets/sfx/referee-whistle.mp3") as AudioStream
	referee_whistle_player.stream = referee_whistle_stream
	add_child(referee_whistle_player)

func _test_sound_effects() -> void:
	_play_kickoff_whistle()
	await get_tree().create_timer(3.50).timeout
	_play_goal_celebration()
	await get_tree().create_timer(0.55).timeout
	_play_crowd_cheer(true)
	await get_tree().create_timer(1.60).timeout
	_play_defeat_sting(true)

func _play_kickoff_whistle() -> void:
	if referee_whistle_player == null or referee_whistle_stream == null or sfx_volume <= 0.0:
		return
	referee_whistle_player.stop()
	referee_whistle_player.stream = referee_whistle_stream
	referee_whistle_player.volume_db = linear_to_db(maxf(sfx_volume, 0.001))
	referee_whistle_player.play()

func _play_goal_celebration() -> void:
	_play_chord_sfx([523.25, 659.25, 783.99, 1046.5], 0.42, -10.0)

func _play_crowd_cheer(allow_menu: bool = false) -> void:
	await get_tree().create_timer(0.45).timeout
	if not allow_menu and state != GameState.MATCH_OVER and not (tournament_mode and state == GameState.PAUSED):
		return
	_play_chord_sfx([293.66, 369.99, 440.0, 554.37, 659.25], 1.0, -8.0, true)

func _play_defeat_sting(allow_menu: bool = false) -> void:
	await get_tree().create_timer(1.6).timeout
	if not allow_menu and state != GameState.MATCH_OVER and not (tournament_mode and state == GameState.PAUSED):
		return
	_play_sfx(493.88, 392.0, 0.24, -12.0)
	await get_tree().create_timer(0.22).timeout
	_play_sfx(349.23, 233.08, 0.52, -10.0)

func _play_chord_sfx(frequencies: Array, duration: float, volume_db: float,
		crowd_voice: bool = false) -> void:
	var gen := AudioStreamGenerator.new()
	gen.mix_rate = MIX_RATE
	gen.buffer_length = maxf(duration + 0.05, 0.10)
	audio_sfx.stream = gen
	audio_sfx.volume_db = volume_db + linear_to_db(maxf(sfx_volume, 0.001))
	audio_sfx.play()
	var playback := audio_sfx.get_stream_playback() as AudioStreamGeneratorPlayback
	if playback == null:
		return
	var total := mini(int(MIX_RATE * duration), playback.get_frames_available())
	var phases: Array[float] = []
	for _frequency in frequencies:
		phases.append(0.0)
	for frame in range(total):
		var time := float(frame) / MIX_RATE
		var progress := float(frame) / float(maxi(total, 1))
		var envelope := minf(time / 0.055, 1.0) * pow(maxf(0.0, 1.0 - progress), 0.62)
		var sample := 0.0
		for index in range(frequencies.size()):
			var frequency := float(frequencies[index])
			var vibrato := 1.0 + 0.004 * sin(time * TAU * (4.0 + index * 0.3))
			phases[index] = fmod(phases[index] + frequency * vibrato / MIX_RATE, 1.0)
			var phase := phases[index] * TAU
			sample += sin(phase) * 0.55 + sin(phase * 2.0) * 0.18 + sin(phase * 3.0) * 0.08
		if crowd_voice:
			var voice_pitch := lerpf(205.0, 320.0, sin(PI * minf(progress * 1.5, 1.0)))
			var voice_phase := time * TAU * voice_pitch
			sample += sin(voice_phase) * 0.30 + sin(voice_phase * 2.0) * 0.17 \
				+ sin(voice_phase * 3.4) * 0.10 + sin(voice_phase * 5.1) * 0.05
		sample = sample / float(maxi(frequencies.size(), 1)) * envelope * 0.34
		playback.push_frame(Vector2(sample, sample))


func _play_sfx(freq_start: float, freq_end: float, duration: float,
		volume_db: float = -10.0) -> void:
	var gen := AudioStreamGenerator.new()
	gen.mix_rate = MIX_RATE
	gen.buffer_length = maxf(duration + 0.05, 0.10)
	audio_sfx.stream = gen
	audio_sfx.volume_db = volume_db + linear_to_db(maxf(sfx_volume, 0.001))
	audio_sfx.play()
	var playback := audio_sfx.get_stream_playback() as AudioStreamGeneratorPlayback
	if playback == null:
		return
	var total := mini(int(MIX_RATE * duration), playback.get_frames_available())
	var phase := 0.0
	for i in range(total):
		var t := float(i) / float(maxf(float(duration), 0.001))
		t = clampf(t, 0.0, 1.0)
		var freq := lerpf(freq_start, freq_end, t)
		var env := (1.0 - t) * minf(t * 20.0, 1.0)
		phase = fmod(phase + freq / MIX_RATE, 1.0)
		var s := sin(phase * TAU) * env * 0.42
		playback.push_frame(Vector2(s, s))

func _build_environment() -> void:
	var bg := ColorRect.new()
	bg.color = Color(0.09, 0.07, 0.06)
	bg.size = Vector2(1080, 1920)
	bg.mouse_filter = Control.MOUSE_FILTER_IGNORE
	add_child(bg)

	_rect(TABLE_RECT.position + Vector2(16, 20), TABLE_RECT.size, Color(0, 0, 0, 0.40))

	_rect(TABLE_RECT.position - Vector2(14, 14), TABLE_RECT.size + Vector2(28, 28),
		Color(0.33, 0.20, 0.11))
	_rect(TABLE_RECT.position - Vector2(14, 14), Vector2(TABLE_RECT.size.x + 28, 4),
		Color(0.45, 0.29, 0.16))

	table_surface = _rect(TABLE_RECT.position, TABLE_RECT.size, Color(0.46, 0.30, 0.17))
	for _pattern_index in range(100):
		var pattern := _rect(Vector2.ZERO, Vector2.ZERO, Color.TRANSPARENT)
		pattern.visible = false
		surface_pattern_nodes.append(pattern)
	_update_surface_visuals()
	_build_futsal_markings()

	var attack_y := _attack_line_y()
	attack_band = Polygon2D.new()
	attack_band.polygon = PackedVector2Array([
		Vector2(TABLE_RECT.position.x, TABLE_RECT.position.y),
		Vector2(TABLE_RECT.end.x, TABLE_RECT.position.y),
		Vector2(TABLE_RECT.end.x, attack_y),
		Vector2(TABLE_RECT.position.x, attack_y)
	])
	attack_band.color = Color(1.0, 0.86, 0.30, 0.055)
	add_child(attack_band)

	attack_line = Line2D.new()
	attack_line.width = 5.0
	attack_line.default_color = Color(1.0, 0.88, 0.30, 0.70)
	attack_line.points = PackedVector2Array([
		Vector2(TABLE_RECT.position.x, attack_y),
		Vector2(TABLE_RECT.end.x, attack_y)
	])
	add_child(attack_line)

	goal_line = Line2D.new()
	goal_line.width = 5.0
	goal_line.z_index = 5
	goal_line.default_color = Color(1.0, 1.0, 1.0, 0.22)
	# Put the indicator through the center of the rear wall, inside the goal posts.
	var rear_goal_y := GOAL_RECT.position.y - WALL_THICKNESS * 0.5
	var line_inset := goal_line.width * 0.5
	goal_line.begin_cap_mode = Line2D.LINE_CAP_NONE
	goal_line.end_cap_mode = Line2D.LINE_CAP_NONE
	goal_line.points = PackedVector2Array([
		Vector2(GOAL_RECT.position.x + line_inset, rear_goal_y),
		Vector2(GOAL_RECT.end.x - line_inset, rear_goal_y)
	])
	add_child(goal_line)

	target_gate_line = Line2D.new()
	target_gate_line.width = 6.0
	target_gate_line.default_color = Color(0.25, 0.92, 1.0, 0.60)
	target_gate_line.visible = false
	add_child(target_gate_line)

	aim_line = Line2D.new()
	aim_line.width = 9.0
	aim_line.default_color = Color(0.25, 1.0, 0.45, 0.92)
	aim_line.visible = false
	add_child(aim_line)

	aim_tip = Polygon2D.new()
	aim_tip.polygon = PackedVector2Array([
		Vector2(0, -14), Vector2(22, 0), Vector2(0, 14)
	])
	aim_tip.color = Color(0.25, 1.0, 0.45, 0.92)
	aim_tip.visible = false
	add_child(aim_tip)

## دیواره‌های میز: توپ از لبه‌ها برمی‌گردد و از دهانهٔ دروازه بالا می‌رود.
## بدون این، شوت‌های پرسرعت (تا ۱۴۶۷px) از میز بیرون می‌رفتند.
func _set_surface_pattern(index: int, pos: Vector2, size: Vector2,
		color: Color, rotation: float = 0.0) -> void:
	if index < 0 or index >= surface_pattern_nodes.size():
		return
	var pattern := surface_pattern_nodes[index]
	pattern.position = pos
	pattern.size = size
	pattern.color = color
	pattern.rotation = rotation
	pattern.visible = true

func _update_surface_visuals() -> void:
	if table_surface == null:
		return
	for pattern in surface_pattern_nodes:
		pattern.visible = false
	var x := TABLE_RECT.position.x
	var y := TABLE_RECT.position.y
	var w := TABLE_RECT.size.x
	var h := TABLE_RECT.size.y
	match selected_surface:
		0:
			table_surface.color = Color("#276a3e")
			for i in range(8):
				_set_surface_pattern(i, Vector2(x + i * 120.0, y), Vector2(120, h),
					Color(0.78, 1.0, 0.72, 0.07 if i % 2 == 0 else 0.015))
			_set_surface_pattern(8, Vector2(x + 28, y + 28), Vector2(w - 56, 3), Color(0.82, 1.0, 0.78, 0.24))
			_set_surface_pattern(9, Vector2(x + 28, y + h - 31), Vector2(w - 56, 3), Color(0.82, 1.0, 0.78, 0.24))
			for i in range(10):
				_set_surface_pattern(10 + i, Vector2(x, y + 150.0 + i * 128.0), Vector2(w, 2),
					Color(0.86, 1.0, 0.83, 0.065))
		1:
			table_surface.color = Color("#116f8e")
			_set_surface_pattern(0, Vector2(x + 12, y + 12), Vector2(w - 24, h - 24), Color(0.35, 0.85, 0.96, 0.055))
		2:
			table_surface.color = Color("#41474b")
			for i in range(80):
				var px := x + fposmod(i * 137.0, w - 8.0)
				var py := y + fposmod(i * 271.0, h - 8.0)
				_set_surface_pattern(i, Vector2(px, py), Vector2(3 + i % 3, 2 + i % 2), Color(0.85, 0.88, 0.85, 0.14))
			for i in range(12):
				_set_surface_pattern(80 + i, Vector2(x + 35 + i * 75.0, y + 86), Vector2(38, 4), Color(0.9, 0.84, 0.66, 0.34))
		3:
			table_surface.color = Color("#764d2b")
			for i in range(1, 9):
				_set_surface_pattern(i - 1, Vector2(x + i * 120.0, y), Vector2(3, h), Color(0.31, 0.18, 0.09, 0.45))
			for i in range(20):
				_set_surface_pattern(8 + i, Vector2(x, y + i * 78.0), Vector2(w, 2), Color(0.93, 0.66, 0.36, 0.055))
		4:
			table_surface.color = Color("#174b59")
			for i in range(6):
				_set_surface_pattern(i, Vector2(x + 52 + i * 166.0, y), Vector2(9, h), Color(0.75, 0.96, 1.0, 0.13))
			for i in range(6):
				_set_surface_pattern(6 + i, Vector2(x + i * 150.0, y + 90), Vector2(24, h - 180), Color(0.48, 0.85, 0.95, 0.06), -0.10)
		5:
			table_surface.color = Color("#762e3c")
			_set_surface_pattern(0, Vector2(x + 24, y + 24), Vector2(w - 48, 5), Color("#e0b66d"))
			_set_surface_pattern(1, Vector2(x + 24, y + h - 29), Vector2(w - 48, 5), Color("#e0b66d"))
			_set_surface_pattern(2, Vector2(x + 24, y + 24), Vector2(5, h - 48), Color("#e0b66d"))
			_set_surface_pattern(3, Vector2(x + w - 29, y + 24), Vector2(5, h - 48), Color("#e0b66d"))
			for i in range(72):
				var px := x + 78 + fposmod(i * 83.0, w - 140)
				var py := y + 80 + fposmod(i * 127.0, h - 150)
				_set_surface_pattern(4 + i, Vector2(px, py), Vector2(8, 8), Color(1.0, 0.79, 0.43, 0.37), PI * 0.25)
		6:
			table_surface.color = Color("#35474c")
			for i in range(90):
				var px := x + fposmod(i * 19.0, w - 4.0)
				var py := y + fposmod(i * 103.0, h - 2.0)
				_set_surface_pattern(i, Vector2(px, py), Vector2(2, 20), Color(0.88, 0.93, 0.87, 0.095))
	_apply_visual_theme()

func _add_futsal_line(points: PackedVector2Array) -> void:
	var line := Line2D.new()
	line.points = points
	line.width = 4.0
	line.default_color = Color(1.0, 0.94, 0.80, 0.72)
	line.joint_mode = Line2D.LINE_JOINT_ROUND
	line.begin_cap_mode = Line2D.LINE_CAP_ROUND
	line.end_cap_mode = Line2D.LINE_CAP_ROUND
	line.visible = selected_surface == 1
	add_child(line)
	futsal_markings.append(line)

func _build_futsal_markings() -> void:
	var x := TABLE_RECT.position.x + 34.0
	var y := TABLE_RECT.position.y + 34.0
	var w := TABLE_RECT.size.x - 68.0
	var h := TABLE_RECT.size.y - 68.0
	_add_futsal_line(PackedVector2Array([
		Vector2(x, y), Vector2(x + w, y), Vector2(x + w, y + h),
		Vector2(x, y + h), Vector2(x, y)
	]))
	_add_futsal_line(PackedVector2Array([Vector2(x, y + h * 0.5), Vector2(x + w, y + h * 0.5)]))
	var center := Vector2(x + w * 0.5, y + h * 0.5)
	var circle := PackedVector2Array()
	for i in range(49):
		var angle := float(i) / 48.0 * TAU
		circle.append(center + Vector2.from_angle(angle) * 92.0)
	_add_futsal_line(circle)
	for top_half in [true, false]:
		var box_y := y + 24.0 if top_half else y + h - 214.0
		_add_futsal_line(PackedVector2Array([
			Vector2(x + w * 0.25, box_y), Vector2(x + w * 0.75, box_y),
			Vector2(x + w * 0.75, box_y + 190.0), Vector2(x + w * 0.25, box_y + 190.0)
		]))
		var arc_center_y := box_y + 190.0 if top_half else box_y
		var arc := PackedVector2Array()
		for i in range(25):
			var angle := PI * float(i) / 24.0
			if not top_half:
				angle += PI
			arc.append(Vector2(center.x, arc_center_y) + Vector2.from_angle(angle) * 74.0)
		_add_futsal_line(arc)
		var penalty_spot := PackedVector2Array()
		var spot_center := Vector2(center.x, y + 190.0 if top_half else y + h - 190.0)
		for i in range(13):
			penalty_spot.append(spot_center + Vector2.from_angle(float(i) / 12.0 * TAU) * 5.0)
		_add_futsal_line(penalty_spot)
	_refresh_futsal_markings()

func _refresh_futsal_markings() -> void:
	for line in futsal_markings:
		line.visible = selected_surface == 1

func _build_walls() -> void:
	var t := WALL_THICKNESS
	var left := TABLE_RECT.position.x
	var right := TABLE_RECT.end.x
	var top := TABLE_RECT.position.y
	var bottom := TABLE_RECT.end.y
	var mouth_l := GOAL_RECT.position.x
	var mouth_r := GOAL_RECT.end.x

	_add_wall(Vector2(left - t * 0.5, (top + bottom) * 0.5), Vector2(t, bottom - top + t * 2.0))
	_add_wall(Vector2(right + t * 0.5, (top + bottom) * 0.5), Vector2(t, bottom - top + t * 2.0))
	_add_wall(Vector2((left + right) * 0.5, bottom + t * 0.5), Vector2(right - left + t * 2.0, t))
	_add_wall(Vector2((left + mouth_l) * 0.5, top - t * 0.5), Vector2(mouth_l - left + t, t))
	_add_wall(Vector2((mouth_r + right) * 0.5, top - t * 0.5), Vector2(right - mouth_r + t, t))
	# دیوارهٔ پشتی تور؛ توپ بعد از گل از قاب دروازه خارج نمی‌شود.
	_add_wall(Vector2(GOAL_RECT.get_center().x, GOAL_RECT.position.y - t * 0.5),
		Vector2(GOAL_RECT.size.x, t), "GoalBackstop", 0.12)
	_refresh_goal_net()

func _add_wall(
		center: Vector2, size: Vector2, node_name: String = "", bounce: float = 0.55
) -> void:
	var wall: StaticBody2D
	if node_name == "GoalBackstop":
		goal_backstop = AnimatableBody2D.new()
		goal_backstop.name = node_name
		goal_backstop.sync_to_physics = true
		wall = goal_backstop
	else:
		wall = StaticBody2D.new()
		if node_name != "":
			wall.name = node_name
	wall.position = center
	var col := CollisionShape2D.new()
	var shape := RectangleShape2D.new()
	shape.size = size
	col.shape = shape
	wall.add_child(col)
	if node_name == "GoalBackstop":
		goal_backstop_shape = col
	var mat := PhysicsMaterial.new()
	mat.bounce = bounce
	mat.friction = 0.05
	wall.physics_material_override = mat
	add_child(wall)

func _rect(pos: Vector2, size: Vector2, color: Color) -> ColorRect:
	var r := ColorRect.new()
	r.position = pos
	r.size = size
	r.color = color
	r.mouse_filter = Control.MOUSE_FILTER_IGNORE
	add_child(r)
	return r

func _attack_line_y() -> float:
	return TABLE_RECT.position.y + TABLE_RECT.size.y * ATTACK_LINE_RATIO

func _build_goal() -> void:
	goal_back_panel = _rect(GOAL_RECT.position - Vector2(16, 16), GOAL_RECT.size + Vector2(32, 18),
		Color(0.07, 0.24, 0.15))
	goal_mesh_panel = _rect(GOAL_RECT.position, GOAL_RECT.size, Color(0.11, 0.50, 0.29))
	_rect(Vector2(GOAL_RECT.position.x, GOAL_RECT.position.y - WALL_THICKNESS),
		Vector2(GOAL_RECT.size.x, WALL_THICKNESS), Color(0.13, 0.34, 0.23))
	for i in range(13):
		var x := GOAL_RECT.position.x + float(i) * GOAL_RECT.size.x / 12.0
		var vertical := Line2D.new()
		vertical.points = PackedVector2Array([Vector2(x, GOAL_RECT.position.y), Vector2(x, GOAL_RECT.end.y)])
		vertical.width = 2.0
		add_child(vertical)
		net_vertical_lines.append(vertical)
	for i in range(6):
		var y := GOAL_RECT.position.y + float(i) * GOAL_RECT.size.y / 5.0
		var horizontal := Line2D.new()
		horizontal.points = PackedVector2Array([Vector2(GOAL_RECT.position.x, y), Vector2(GOAL_RECT.end.x, y)])
		horizontal.width = 2.0
		add_child(horizontal)
		net_horizontal_lines.append(horizontal)
	for direction in [-1.0, 1.0]:
		for i in range(8):
			var x := GOAL_RECT.position.x + float(i) * GOAL_RECT.size.x / 7.0
			var diagonal := Line2D.new()
			var end_x := clampf(x + direction * 68.0,
				GOAL_RECT.position.x + 2.0, GOAL_RECT.end.x - 2.0)
			diagonal.points = PackedVector2Array([
				Vector2(x, GOAL_RECT.position.y + 2.0), Vector2(end_x, GOAL_RECT.end.y - 2.0)
			])
			diagonal.width = 1.2
			add_child(diagonal)
			net_diagonal_lines.append(diagonal)
	var crease_paths := [
		PackedVector2Array([Vector2(0.06, 0.08), Vector2(0.15, 0.31), Vector2(0.09, 0.58), Vector2(0.19, 0.92)]),
		PackedVector2Array([Vector2(0.36, 0.04), Vector2(0.29, 0.28), Vector2(0.42, 0.52), Vector2(0.34, 0.94)]),
		PackedVector2Array([Vector2(0.68, 0.05), Vector2(0.59, 0.35), Vector2(0.75, 0.62), Vector2(0.66, 0.94)]),
		PackedVector2Array([Vector2(0.97, 0.12), Vector2(0.84, 0.39), Vector2(0.94, 0.68)]),
		PackedVector2Array([Vector2(0.04, 0.73), Vector2(0.31, 0.67), Vector2(0.58, 0.78), Vector2(0.94, 0.69)])
	]
	for i in range(crease_paths.size()):
		var crease := Line2D.new()
		for point in crease_paths[i]:
			crease.add_point(GOAL_RECT.position + point * GOAL_RECT.size)
		crease.width = 2.2 if i % 2 == 0 else 1.6
		crease.default_color = Color(0.36, 0.27, 0.16, 0.42) if i % 2 == 0 else Color(1.0, 0.96, 0.85, 0.58)
		add_child(crease)
		paper_crease_lines.append(crease)
	_refresh_goal_net()

	gate_led_left = _rect(Vector2(GOAL_RECT.position.x - 30, GOAL_RECT.position.y + 40),
		Vector2(20, 20), Color(1.0, 0.15, 0.15))
	gate_led_right = _rect(Vector2(GOAL_RECT.end.x + 10, GOAL_RECT.position.y + 40),
		Vector2(20, 20), Color(1.0, 0.15, 0.15))

	gate_left = _create_gate_door(Vector2(GOAL_RECT.position.x, GOAL_RECT.end.y - 22))
	gate_right = _create_gate_door(Vector2(GOAL_RECT.position.x + 150, GOAL_RECT.end.y - 22))

func _refresh_goal_net() -> void:
	if goal_mesh_panel == null:
		return
	var back_colors := [Color("#0e3e28"), Color("#172126"), Color("#123a58"),
		Color("#827052"), Color("#122a42")]
	var mesh_colors := [Color("#23864d"), Color("#53666b"), _player_team_color(current_player),
		Color("#e5d7b4"), Color(0.18, 0.63, 0.78, 0.58)]
	var net_colors := [Color(1, 1, 1, 0.25), Color(0.84, 0.91, 0.95, 0.65),
		_player_team_color(current_player).lightened(0.28), Color(1.0, 0.91, 0.72, 0.72),
		Color(0.42, 0.91, 1.0, 0.45)]
	goal_back_panel.color = back_colors[selected_net_style]
	goal_mesh_panel.color = mesh_colors[selected_net_style]
	goal_mesh_panel.modulate.a = 0.78 if selected_net_style == 4 else 1.0
	for line in net_vertical_lines:
		line.visible = selected_net_style != 1 and selected_net_style != 3
		line.default_color = net_colors[selected_net_style]
		line.width = 3.4 if selected_net_style == 2 else 2.8 if selected_net_style == 4 else 2.0
	for line in net_horizontal_lines:
		line.visible = selected_net_style != 1 and selected_net_style != 3
		line.default_color = net_colors[selected_net_style]
		line.width = 1.6 if selected_net_style == 0 else 2.0 if selected_net_style == 4 else 2.4
	for line in net_diagonal_lines:
		line.visible = selected_net_style == 1
		line.default_color = net_colors[selected_net_style]
		line.width = 1.2
	for line in paper_crease_lines:
		line.visible = selected_net_style == 3
	if gate_left != null:
		var door_colors := [Color("#d13038"), Color("#718087"), _player_team_color(current_player),
			Color("#bb9a65"), Color("#248aa5")]
		for door in [gate_left, gate_right]:
			var body := door.get_child(0) as ColorRect
			body.color = door_colors[selected_net_style]
	if goal_backstop != null and goal_backstop.physics_material_override is PhysicsMaterial:
		var backstop_material := goal_backstop.physics_material_override as PhysicsMaterial
		backstop_material.bounce = 0.04 if selected_net_style == 4 else 0.12

func _animate_soft_net() -> void:
	if selected_net_style != 4 or reduced_motion:
		return
	if net_vibration_tween != null and net_vibration_tween.is_valid():
		net_vibration_tween.kill()
	goal_mesh_panel.position = GOAL_RECT.position
	for line in net_vertical_lines + net_horizontal_lines:
		line.position = Vector2.ZERO
	if goal_backstop_shape != null:
		if net_backstop_tween != null and net_backstop_tween.is_valid():
			net_backstop_tween.kill()
		goal_backstop_shape.position = Vector2(0.0, -12.0)
		net_backstop_tween = create_tween()
		net_backstop_tween.tween_property(goal_backstop_shape, "position",
			Vector2.ZERO, 0.30).set_trans(Tween.TRANS_CUBIC).set_ease(Tween.EASE_OUT)
		_vibrate_haptics(0.025)
	net_vibration_tween = create_tween().set_parallel(true)
	net_vibration_tween.tween_property(goal_mesh_panel, "position:y", GOAL_RECT.position.y - 7.0, 0.055)
	net_vibration_tween.tween_property(goal_mesh_panel, "position:y", GOAL_RECT.position.y, 0.28).set_delay(0.055)
	net_vibration_tween.tween_property(goal_mesh_panel, "modulate:a", 1.0, 0.045)
	for line in net_vertical_lines + net_horizontal_lines:
		var base_width := line.width
		net_vibration_tween.tween_property(line, "position:y", -7.0, 0.055)
		net_vibration_tween.tween_property(line, "position:y", 0.0, 0.28).set_delay(0.055)
		net_vibration_tween.tween_property(line, "width", base_width + 1.8, 0.05)
		net_vibration_tween.tween_property(line, "width", base_width, 0.22).set_delay(0.05)
	net_vibration_tween.tween_property(goal_mesh_panel, "modulate:a", 0.78, 0.24).set_delay(0.05)

## AnimatableBody2D تا وقتی position با تویین جابه‌جا می‌شود، شکل برخورد هم حرکت کند.
func _create_gate_door(pos: Vector2) -> AnimatableBody2D:
	var door := AnimatableBody2D.new()
	door.position = pos
	door.sync_to_physics = false

	var body := ColorRect.new()
	body.size = Vector2(150, 22)
	body.position = Vector2(0, 0)
	body.color = Color(0.82, 0.19, 0.22)
	body.mouse_filter = Control.MOUSE_FILTER_IGNORE
	door.add_child(body)

	var stripe := ColorRect.new()
	stripe.position = Vector2(8, 8)
	stripe.size = Vector2(134, 5)
	stripe.color = Color(1.0, 0.78, 0.24, 0.92)
	stripe.mouse_filter = Control.MOUSE_FILTER_IGNORE
	door.add_child(stripe)

	var col := CollisionShape2D.new()
	var shape := RectangleShape2D.new()
	shape.size = Vector2(150, 22)
	col.shape = shape
	col.position = Vector2(75, 11)
	door.add_child(col)

	add_child(door)
	return door

func _set_gate(open: bool, instant: bool = false) -> void:
	var changed := gate_open != open
	gate_open = open

	var led := Color(0.25, 1.0, 0.42) if open else Color(1.0, 0.18, 0.18)
	if gate_led_left != null:
		gate_led_left.color = led
	if gate_led_right != null:
		gate_led_right.color = led
	if goal_line != null:
		goal_line.default_color = Color(0.28, 1.0, 0.58, 0.92) if open else Color(1.0, 1.0, 1.0, 0.22)

	var left_x := GOAL_RECT.position.x - 150.0 if open else GOAL_RECT.position.x
	var right_x := GOAL_RECT.end.x if open else GOAL_RECT.position.x + 150.0

	if gate_tween != null and gate_tween.is_valid():
		gate_tween.kill()

	if instant or reduced_motion:
		gate_left.position.x = left_x
		gate_right.position.x = right_x
		return

	gate_tween = create_tween().set_parallel(true)
	gate_tween.set_trans(Tween.TRANS_BACK).set_ease(Tween.EASE_OUT)
	gate_tween.tween_property(gate_left, "position:x", left_x, 0.34)
	gate_tween.tween_property(gate_right, "position:x", right_x, 0.34)

	if open and changed:
		if practice_mode:
			practice_gate_done = true
			status_label.text = "تمرین ۳/۳ · مسیر باز شد؛ توپ را به دروازه بفرست!"
		if gate_particles != null:
			gate_particles.restart()
		_play_sfx(420.0, 880.0, 0.20)
		_trigger_shake(6.0)

func _is_gate_open_for(p: Vector2) -> bool:
	if gate_left == null or gate_right == null:
		return false
	var gap_left := gate_left.position.x + 150.0
	var gap_right := gate_right.position.x
	return p.x - BALL_RADIUS > gap_left and p.x + BALL_RADIUS < gap_right

func _build_particles() -> void:
	goal_particles = CPUParticles2D.new()
	goal_particles.position = Vector2(GOAL_RECT.get_center().x, GOAL_RECT.position.y + 40)
	goal_particles.emitting = false
	goal_particles.one_shot = true
	goal_particles.explosiveness = 0.9
	goal_particles.amount = 48
	goal_particles.lifetime = 1.1
	goal_particles.direction = Vector2(0, 1)
	goal_particles.spread = 90.0
	goal_particles.initial_velocity_min = 220.0
	goal_particles.initial_velocity_max = 520.0
	goal_particles.scale_amount_min = 7.0
	goal_particles.scale_amount_max = 15.0
	goal_particles.color = Color(1.0, 0.88, 0.22)
	add_child(goal_particles)

	gate_particles = CPUParticles2D.new()
	gate_particles.position = Vector2(GOAL_RECT.get_center().x, GOAL_RECT.end.y - 10.0)
	gate_particles.emitting = false
	gate_particles.one_shot = true
	gate_particles.explosiveness = 0.85
	gate_particles.amount = 26
	gate_particles.lifetime = 0.55
	gate_particles.direction = Vector2(0, 1)
	gate_particles.spread = 120.0
	gate_particles.initial_velocity_min = 120.0
	gate_particles.initial_velocity_max = 280.0
	gate_particles.scale_amount_min = 4.0
	gate_particles.scale_amount_max = 9.0
	gate_particles.color = Color(0.25, 1.0, 0.65)
	add_child(gate_particles)

func _panel_style(background: Color, border: Color, radius: int = 20) -> StyleBoxFlat:
	var style := StyleBoxFlat.new()
	style.bg_color = background
	style.border_color = border
	style.border_width_left = 2
	style.border_width_top = 2
	style.border_width_right = 2
	style.border_width_bottom = 2
	style.corner_radius_top_left = radius
	style.corner_radius_top_right = radius
	style.corner_radius_bottom_left = radius
	style.corner_radius_bottom_right = radius
	style.shadow_color = Color(0.0, 0.0, 0.0, 0.42)
	style.shadow_size = 12
	style.shadow_offset = Vector2(0, 6)
	return style

func _style_button(button: Button, background: Color) -> void:
	button.add_theme_stylebox_override("normal", _panel_style(
		background, Color(1.0, 0.83, 0.48, 0.72), 18))
	button.add_theme_stylebox_override("hover", _panel_style(
		background.lightened(0.12), Color(1.0, 0.91, 0.68), 18))
	button.add_theme_stylebox_override("pressed", _panel_style(
		background.darkened(0.14), Color(1.0, 0.75, 0.32), 18))
	button.add_theme_color_override("font_color", Color(1.0, 0.97, 0.88))
	button.add_theme_color_override("font_hover_color", Color.WHITE)
	button.add_theme_color_override("font_pressed_color", Color.WHITE)

func _build_hud() -> void:
	var hud := CanvasLayer.new()
	hud.name = "Hud"
	add_child(hud)

	hud_root = Control.new()
	hud_root.name = "HudRoot"
	hud_root.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
	hud_root.mouse_filter = Control.MOUSE_FILTER_IGNORE
	hud_root.process_mode = Node.PROCESS_MODE_ALWAYS
	hud.add_child(hud_root)

	top_bar = ColorRect.new()
	top_bar.color = Color(0.06, 0.05, 0.04, 0.94)
	top_bar.mouse_filter = Control.MOUSE_FILTER_IGNORE
	hud_root.add_child(top_bar)

	score_card_p1 = Panel.new()
	score_card_p1.mouse_filter = Control.MOUSE_FILTER_IGNORE
	score_card_p1.add_theme_stylebox_override("panel", _panel_style(
		Color(0.035, 0.13, 0.21, 0.96), Color(0.24, 0.67, 0.95, 0.72), 14))
	hud_root.add_child(score_card_p1)
	score_card_p2 = Panel.new()
	score_card_p2.mouse_filter = Control.MOUSE_FILTER_IGNORE
	score_card_p2.add_theme_stylebox_override("panel", _panel_style(
		Color(0.22, 0.055, 0.075, 0.96), Color(0.96, 0.35, 0.39, 0.72), 14))
	hud_root.add_child(score_card_p2)
	top_info_card = Panel.new()
	top_info_card.mouse_filter = Control.MOUSE_FILTER_IGNORE
	top_info_card.add_theme_stylebox_override("panel", _panel_style(
		Color(0.045, 0.07, 0.085, 0.94), Color(0.50, 0.59, 0.62, 0.38), 14))
	hud_root.add_child(top_info_card)

	p1_score_label = _label(hud_root, Vector2.ZERO, 20, Color(0.72, 0.88, 0.98))
	p1_score_label.horizontal_alignment = HORIZONTAL_ALIGNMENT_RIGHT
	p1_score_label.clip_text = true
	p2_score_label = _label(hud_root, Vector2.ZERO, 20, Color(1.0, 0.78, 0.78))
	p2_score_label.horizontal_alignment = HORIZONTAL_ALIGNMENT_RIGHT
	p2_score_label.clip_text = true
	p1_score_value = _label(hud_root, Vector2.ZERO, 34, Color.WHITE)
	p1_score_value.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	p2_score_value = _label(hud_root, Vector2.ZERO, 34, Color.WHITE)
	p2_score_value.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	turn_info_label = _label(hud_root, Vector2.ZERO, 25, Color(0.98, 0.96, 0.90))
	turn_info_label.horizontal_alignment = HORIZONTAL_ALIGNMENT_RIGHT
	turn_info_label.clip_text = true
	status_label = _label(hud_root, Vector2.ZERO, 22, Color(1.0, 0.90, 0.56))
	status_label.horizontal_alignment = HORIZONTAL_ALIGNMENT_RIGHT
	status_label.clip_text = true

	goal_meter_bg = ColorRect.new()
	goal_meter_bg.color = Color(1, 1, 1, 0.16)
	goal_meter_bg.mouse_filter = Control.MOUSE_FILTER_IGNORE
	hud_root.add_child(goal_meter_bg)
	goal_meter = ColorRect.new()
	goal_meter.color = Color(1.0, 0.35, 0.35)
	goal_meter.mouse_filter = Control.MOUSE_FILTER_IGNORE
	hud_root.add_child(goal_meter)

	menu_button = _new_button(hud_root, "توقف Ⅱ")
	_style_button(menu_button, Color(0.30, 0.22, 0.13, 1.0))
	menu_button.pressed.connect(_on_menu_pressed)

	banner_label = _label(hud_root, Vector2.ZERO, 48, Color.WHITE)
	banner_label.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	banner_label.vertical_alignment = VERTICAL_ALIGNMENT_CENTER
	banner_label.modulate = Color(1, 1, 1, 0)
	toast_label = _label(hud_root, Vector2.ZERO, 20, Color.WHITE)
	toast_label.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	toast_label.modulate = Color(1, 1, 1, 0)

	# منوی شروع و تنظیم تعداد حرکت؛ با چیدمان صریح در هر دو جهت صفحه.
	menu_overlay = ColorRect.new()
	menu_overlay.color = Color(0.025, 0.02, 0.018, 0.88)
	menu_overlay.mouse_filter = Control.MOUSE_FILTER_STOP
	hud_root.add_child(menu_overlay)
	var glow_gradient := Gradient.new()
	glow_gradient.colors = PackedColorArray([
		Color(0.58, 0.34, 0.13, 0.42), Color(0.10, 0.07, 0.05, 0.0)
	])
	var glow_texture := GradientTexture2D.new()
	glow_texture.gradient = glow_gradient
	glow_texture.width = 512
	glow_texture.height = 512
	glow_texture.fill = GradientTexture2D.FILL_RADIAL
	glow_texture.fill_from = Vector2(0.5, 0.42)
	glow_texture.fill_to = Vector2(0.95, 0.95)
	var glow_rect := TextureRect.new()
	glow_rect.texture = glow_texture
	glow_rect.expand_mode = TextureRect.EXPAND_IGNORE_SIZE
	glow_rect.stretch_mode = TextureRect.STRETCH_SCALE
	glow_rect.set_anchors_and_offsets_preset(Control.PRESET_FULL_RECT)
	glow_rect.mouse_filter = Control.MOUSE_FILTER_IGNORE
	menu_overlay.add_child(glow_rect)
	menu_panel = Panel.new()
	menu_panel.mouse_filter = Control.MOUSE_FILTER_STOP
	menu_panel.add_theme_stylebox_override("panel", _panel_style(
		Color(0.07, 0.055, 0.046, 0.98), Color(0.78, 0.57, 0.28, 0.92), 32))
	menu_overlay.add_child(menu_panel)

	menu_kicker = _label(menu_panel, Vector2.ZERO, 16, Color(0.86, 0.68, 0.40))
	menu_kicker.text = "کاغذی • آرکید • دونفره"
	menu_kicker.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	menu_title = _label(menu_panel, Vector2.ZERO, 42, Color(1.0, 0.83, 0.48))
	menu_title.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	menu_hint = _label(menu_panel, Vector2.ZERO, 20, Color(0.90, 0.88, 0.82))
	menu_hint.text = "دوئل کاغذی؛ سه توپ، یک قهرمان"
	menu_hint.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	menu_emblem = _label(menu_panel, Vector2.ZERO, 38, Color(0.96, 0.89, 0.72))
	menu_emblem.text = "●  ─  ●  ─  ●"
	menu_emblem.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	menu_emblem.visible = false
	rank_label = _label(menu_panel, Vector2.ZERO, 17, Color(1.0, 0.84, 0.50))
	rank_label.horizontal_alignment = HORIZONTAL_ALIGNMENT_RIGHT
	quest_label = _label(menu_panel, Vector2.ZERO, 14, Color(0.55, 0.86, 0.89))
	quest_label.horizontal_alignment = HORIZONTAL_ALIGNMENT_RIGHT
	rank_progress = ProgressBar.new()
	rank_progress.min_value = 0.0
	rank_progress.max_value = 20.0
	rank_progress.show_percentage = false
	rank_progress.add_theme_stylebox_override("background", _panel_style(
		Color(0.025, 0.045, 0.06, 0.95), Color(0.32, 0.66, 0.72, 0.48), 8))
	var rank_fill := StyleBoxFlat.new()
	rank_fill.bg_color = Color(0.28, 0.84, 0.77, 1.0)
	rank_fill.set_corner_radius_all(8)
	rank_progress.add_theme_stylebox_override("fill", rank_fill)
	rank_progress.mouse_filter = Control.MOUSE_FILTER_IGNORE
	menu_panel.add_child(rank_progress)
	menu_row_panels.clear()
	for _row_index in range(2):
		var row_panel := Panel.new()
		row_panel.mouse_filter = Control.MOUSE_FILTER_IGNORE
		row_panel.add_theme_stylebox_override("panel", _panel_style(
			Color(0.035, 0.045, 0.055, 0.72), Color(0.88, 0.70, 0.40, 0.20), 20))
		menu_panel.add_child(row_panel)
		menu_row_panels.append(row_panel)
	menu_accent = ColorRect.new()
	menu_accent.color = Color(0.92, 0.64, 0.28, 0.9)
	menu_accent.mouse_filter = Control.MOUSE_FILTER_IGNORE
	menu_panel.add_child(menu_accent)
	menu_tab_buttons.clear()
	var menu_tab_names := ["مسابقه", "جام", "تنظیمات", "رکوردها"]
	for tab_index in range(menu_tab_names.size()):
		var tab := _new_button(menu_panel, menu_tab_names[tab_index])
		tab.pressed.connect(_set_menu_tab.bind(tab_index))
		_style_button(tab, Color(0.14, 0.16, 0.18, 1.0))
		menu_tab_buttons.append(tab)
	move_count_label = _label(menu_panel, Vector2.ZERO, 30, Color.WHITE)
	move_count_label.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	moves_down_button = _new_button(menu_panel, "−")
	moves_down_button.pressed.connect(_change_configured_moves.bind(-1))
	moves_up_button = _new_button(menu_panel, "+")
	moves_up_button.pressed.connect(_change_configured_moves.bind(1))
	score_target_label = _label(menu_panel, Vector2.ZERO, 26, Color(1.0, 0.88, 0.62))
	score_target_label.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	score_down_button = _new_button(menu_panel, "−")
	score_down_button.pressed.connect(_change_winning_score.bind(-1))
	score_up_button = _new_button(menu_panel, "+")
	score_up_button.pressed.connect(_change_winning_score.bind(1))
	vs_ai_button = _new_button(menu_panel, "👤 دو نفره")
	vs_ai_button.pressed.connect(_toggle_ai_mode)
	ai_difficulty_button = _new_button(menu_panel, "هوش مصنوعی: معمولی")
	ai_difficulty_button.pressed.connect(_cycle_ai_difficulty)
	professional_button = _new_button(menu_panel, "✦ ورود به میدان حرفه‌ای")
	professional_button.tooltip_text = "در دستگاه‌های پشتیبان، فشار انگشت قدرت را تعیین می‌کند؛ در غیر این صورت فلیک سریع."
	professional_button.pressed.connect(_on_professional_mode_pressed)
	surface_cycle_button = _new_button(menu_panel, "🏟 زمین: میز چوبی · لمس برای تغییر")
	surface_cycle_button.pressed.connect(_cycle_surface)
	net_style_button = _new_button(menu_panel, "تور دروازه: کلاسیک")
	net_style_button.pressed.connect(_cycle_net_style)
	haptics_button = _new_button(menu_panel, "لرزش: روشن")
	haptics_button.pressed.connect(_toggle_haptics)
	reduced_motion_button = _new_button(menu_panel, "کاهش حرکت: خاموش")
	reduced_motion_button.pressed.connect(_toggle_reduced_motion)
	colorblind_button = _new_button(menu_panel, "سازگار با کوررنگی: خاموش")
	colorblind_button.pressed.connect(_toggle_colorblind_palette)
	sfx_volume_slider = HSlider.new()
	sfx_volume_slider.min_value = 0.0
	sfx_volume_slider.max_value = 1.0
	sfx_volume_slider.step = 0.05
	sfx_volume_slider.value = sfx_volume
	sfx_volume_slider.value_changed.connect(_on_sfx_volume_changed)
	sfx_volume_slider.mouse_filter = Control.MOUSE_FILTER_STOP
	menu_panel.add_child(sfx_volume_slider)
	sfx_volume_label = _label(menu_panel, Vector2.ZERO, 16, Color(0.86, 0.82, 0.74))
	sfx_volume_label.text = "صدای افکت‌ها"
	sound_test_button = _new_button(menu_panel, "🔊 پخش نمونهٔ سوت و صداها")
	sound_test_button.pressed.connect(_test_sound_effects)
	_style_button(sound_test_button, Color(0.20, 0.27, 0.30, 1.0))
	progress_label = _label(menu_panel, Vector2.ZERO, 20, Color(0.95, 0.91, 0.84))
	progress_label.autowrap_mode = TextServer.AUTOWRAP_WORD_SMART
	progress_label.vertical_alignment = VERTICAL_ALIGNMENT_TOP
	achievement_label = _label(menu_panel, Vector2.ZERO, 19, Color(1.0, 0.84, 0.49))
	achievement_label.autowrap_mode = TextServer.AUTOWRAP_WORD_SMART
	achievement_label.vertical_alignment = VERTICAL_ALIGNMENT_TOP
	daily_challenge_button = _new_button(menu_panel, "چالش روزانه")
	daily_challenge_button.pressed.connect(_start_daily_challenge)
	tournament_kind_button = _new_button(menu_panel, "جام ملت‌ها · لمس برای انتخاب جام باشگاه‌ها")
	tournament_kind_button.pressed.connect(_cycle_tournament_kind)
	tournament_size_button = _new_button(menu_panel, "تعداد تیم‌ها: ۴")
	tournament_size_button.pressed.connect(_cycle_tournament_size)
	tournament_human_count_button = _new_button(menu_panel, "بازیکنان انسانی: ۱")
	tournament_human_count_button.pressed.connect(_cycle_tournament_human_players)
	tournament_team1_button = _new_button(menu_panel, "آبی · ایران")
	tournament_team1_button.pressed.connect(_cycle_tournament_team.bind(0))
	tournament_team2_button = _new_button(menu_panel, "قرمز · ژاپن")
	tournament_team2_button.pressed.connect(_cycle_tournament_team.bind(1))
	tournament_team3_button = _new_button(menu_panel, "بازیکن ۳ · تیم")
	tournament_team3_button.pressed.connect(_cycle_tournament_team.bind(2))
	tournament_team4_button = _new_button(menu_panel, "بازیکن ۴ · تیم")
	tournament_team4_button.pressed.connect(_cycle_tournament_team.bind(3))
	tournament_start_button = _new_button(menu_panel, "🏆 شروع جام حذفی دونفره · بهترین از ۳ بازی")
	tournament_start_button.pressed.connect(_on_tournament_start_pressed)
	start_game_button = _new_button(menu_panel, "شروع بازی با تنظیمات")
	quick_game_button = _new_button(menu_panel, "بازی سریع · دو گل، سه حرکت")
	quick_game_button.pressed.connect(_on_quick_game_pressed)
	practice_button = _new_button(menu_panel, "تمرین تعاملی · پاس، بازکردن مسیر، گل")
	practice_button.pressed.connect(_on_practice_pressed)
	_style_button(start_game_button, Color(0.43, 0.25, 0.10, 1.0))
	_style_button(quick_game_button, Color(0.16, 0.27, 0.31, 1.0))
	_style_button(professional_button, Color(0.48, 0.30, 0.11, 1.0))
	_style_button(surface_cycle_button, Color(0.14, 0.18, 0.18, 1.0))
	_style_button(net_style_button, Color(0.15, 0.22, 0.24, 1.0))
	_style_button(tournament_kind_button, Color(0.10, 0.20, 0.27, 1.0))
	_style_button(tournament_size_button, Color(0.12, 0.24, 0.30, 1.0))
	_style_button(tournament_human_count_button, Color(0.15, 0.23, 0.28, 1.0))
	_style_button(tournament_team3_button, Color(0.12, 0.20, 0.28, 1.0))
	_style_button(tournament_team4_button, Color(0.28, 0.13, 0.18, 1.0))
	_style_button(vs_ai_button, Color(0.10, 0.18, 0.23, 1.0))
	_style_button(ai_difficulty_button, Color(0.13, 0.16, 0.20, 1.0))
	_style_button(tournament_team1_button, Color(0.07, 0.17, 0.27, 1.0))
	_style_button(tournament_team2_button, Color(0.28, 0.10, 0.13, 1.0))
	_style_button(tournament_start_button, Color(0.10, 0.32, 0.40, 1.0))
	_style_button(moves_down_button, Color(0.16, 0.14, 0.12, 1.0))
	_style_button(moves_up_button, Color(0.16, 0.14, 0.12, 1.0))
	_style_button(score_down_button, Color(0.16, 0.14, 0.12, 1.0))
	_style_button(score_up_button, Color(0.16, 0.14, 0.12, 1.0))
	start_game_button.pressed.connect(_on_start_game_pressed)

	exit_confirmation = ConfirmationDialog.new()
	exit_confirmation.title = "خروج از بازی؟"
	exit_confirmation.dialog_text = "می‌خواهید از سه‌توپ خارج شوید؟"
	exit_confirmation.ok_button_text = "خروج"
	exit_confirmation.confirmed.connect(_on_exit_confirmed)
	add_child(exit_confirmation)
	exit_confirmation.get_cancel_button().text = "ماندن"

	tutorial_overlay = ColorRect.new()
	tutorial_overlay.color = Color(0.025, 0.02, 0.018, 0.92)
	tutorial_overlay.mouse_filter = Control.MOUSE_FILTER_STOP
	tutorial_overlay.visible = false
	hud_root.add_child(tutorial_overlay)
	tutorial_panel = Panel.new()
	tutorial_panel.add_theme_stylebox_override("panel", _panel_style(
		Color(0.07, 0.055, 0.046, 0.99), Color(0.38, 0.72, 0.78, 0.82), 28))
	tutorial_panel.mouse_filter = Control.MOUSE_FILTER_STOP
	tutorial_overlay.add_child(tutorial_panel)
	tutorial_title = _label(tutorial_panel, Vector2.ZERO, 38, Color(1.0, 0.83, 0.48))
	tutorial_title.text = "آموزش کوتاه"
	tutorial_title.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	tutorial_text = _label(tutorial_panel, Vector2.ZERO, 22, Color(0.95, 0.92, 0.86))
	tutorial_text.text = "۱) عادی: توپ را خلاف جهت شوت بکشید. " \
		+ "حرفه‌ای: یک فلیک رو به جلو بزنید؛ فشار لمس قدرت را می‌سازد، نه نگه‌داشتن انگشت.\n\n" \
		+ "۲) هر شوت باید از شکاف دو توپ دیگر رد شود؛ برخورد با توپ یا نرسیدن به شکاف خطاست.\n\n" \
		+ "۳) پس از عبور توپ از خط میانی، صبر کنید تا بایستد و مسیر آزاد شود؛ " \
		+ "برای گل باید تمام توپ از خط دروازه رد شود.\n\n" \
		+ "۴) در حالت حرفه‌ای، گل از حرکت سوم به بعد مجاز است؛ تعداد حرکت را از منو تنظیم کنید."
	tutorial_text.autowrap_mode = TextServer.AUTOWRAP_WORD_SMART
	tutorial_text.vertical_alignment = VERTICAL_ALIGNMENT_CENTER
	tutorial_guide_demo = _label(tutorial_panel, Vector2.ZERO, 24, Color(0.40, 0.91, 1.0))
	tutorial_guide_demo.text = "خط راهنمای شوت:  توپ  ─────────▶  مسیر"
	tutorial_guide_demo.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	tutorial_continue_button = _new_button(tutorial_panel, "متوجه شدم؛ شروع بازی")
	_style_button(tutorial_continue_button, Color(0.43, 0.25, 0.10, 1.0))
	tutorial_continue_button.pressed.connect(_on_tutorial_continue_pressed)
	_build_victory_overlay()
	_build_pause_overlay()
	_set_menu_tab(0)
	_refresh_tournament_menu()

	_refresh_layout()

func _build_victory_overlay() -> void:
	victory_overlay = ColorRect.new()
	victory_overlay.color = Color(0.015, 0.02, 0.025, 0.84)
	victory_overlay.mouse_filter = Control.MOUSE_FILTER_STOP
	victory_overlay.visible = false
	hud_root.add_child(victory_overlay)
	victory_panel = Panel.new()
	victory_panel.add_theme_stylebox_override("panel", _panel_style(
		Color(0.075, 0.085, 0.095, 0.99), Color(0.95, 0.72, 0.32, 0.88), 30))
	victory_overlay.add_child(victory_panel)
	victory_cup = _label(victory_panel, Vector2.ZERO, 54, Color(1.0, 0.82, 0.40))
	victory_cup.text = "🏆"
	victory_cup.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	victory_title = _label(victory_panel, Vector2.ZERO, 40, Color(1.0, 0.85, 0.52))
	victory_title.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	victory_summary = _label(victory_panel, Vector2.ZERO, 24, Color(0.95, 0.91, 0.84))
	victory_summary.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	victory_replay_button = _new_button(victory_panel, "بازی دوباره")
	victory_menu_button = _new_button(victory_panel, "بازگشت به منو")
	_style_button(victory_replay_button, Color(0.44, 0.29, 0.12, 1.0))
	_style_button(victory_menu_button, Color(0.16, 0.18, 0.20, 1.0))
	victory_replay_button.pressed.connect(_on_victory_replay_pressed)
	victory_menu_button.pressed.connect(_show_main_menu)

func _build_pause_overlay() -> void:
	pause_overlay = ColorRect.new()
	pause_overlay.color = Color(0.01, 0.02, 0.03, 0.84)
	pause_overlay.mouse_filter = Control.MOUSE_FILTER_STOP
	pause_overlay.visible = false
	pause_overlay.process_mode = Node.PROCESS_MODE_ALWAYS
	hud_root.add_child(pause_overlay)
	pause_panel = Panel.new()
	pause_panel.add_theme_stylebox_override("panel", _panel_style(
		Color(0.065, 0.08, 0.095, 0.99), Color(0.88, 0.70, 0.40, 0.9), 28))
	pause_panel.process_mode = Node.PROCESS_MODE_ALWAYS
	pause_overlay.add_child(pause_panel)
	pause_title = _label(pause_panel, Vector2.ZERO, 38, Color(1.0, 0.83, 0.48))
	pause_title.text = "بازی متوقف شد"
	pause_title.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
	bracket_scroll = ScrollContainer.new()
	bracket_scroll.horizontal_scroll_mode = ScrollContainer.SCROLL_MODE_DISABLED
	bracket_scroll.mouse_filter = Control.MOUSE_FILTER_STOP
	pause_panel.add_child(bracket_scroll)
	bracket_label = _label(bracket_scroll, Vector2.ZERO, 16, Color(0.90, 0.92, 0.92))
	bracket_label.autowrap_mode = TextServer.AUTOWRAP_WORD_SMART
	bracket_label.vertical_alignment = VERTICAL_ALIGNMENT_TOP
	bracket_label.size_flags_horizontal = Control.SIZE_EXPAND_FILL
	bracket_label.text = "پیش‌نمایش جدول جام"
	pause_resume_button = _new_button(pause_panel, "ادامهٔ بازی")
	pause_resume_button.pressed.connect(_resume_game)
	pause_menu_button = _new_button(pause_panel, "بازگشت به منو")
	pause_menu_button.pressed.connect(_leave_match_for_menu)
	_style_button(pause_resume_button, Color(0.14, 0.37, 0.32, 1.0))
	_style_button(pause_menu_button, Color(0.24, 0.16, 0.13, 1.0))

func _label(parent: Control, initial_position: Vector2, font_size: int, color: Color) -> Label:
	var label := Label.new()
	label.position = initial_position
	label.add_theme_font_size_override("font_size", font_size)
	label.add_theme_color_override("font_color", color)
	label.add_theme_color_override("font_outline_color", Color(0.0, 0.0, 0.0, 0.62))
	label.add_theme_constant_override("outline_size", 1)
	label.vertical_alignment = VERTICAL_ALIGNMENT_CENTER
	label.mouse_filter = Control.MOUSE_FILTER_IGNORE
	parent.add_child(label)
	return label

func _new_button(parent: Control, text: String) -> Button:
	var button := Button.new()
	button.text = text
	button.focus_mode = Control.FOCUS_NONE
	button.mouse_filter = Control.MOUSE_FILTER_STOP
	parent.add_child(button)
	return button

func _layout_label(node: Control, rect: Rect2, font_size: int) -> void:
	node.position = rect.position
	node.size = rect.size
	node.add_theme_font_size_override("font_size", font_size)

func _scaled_rect(rect: Rect2, factor: float) -> Rect2:
	return Rect2(rect.position * factor, rect.size * factor)

func _refresh_layout() -> void:
	if get_viewport() == null:
		return
	var view_size := get_viewport().get_visible_rect().size
	if view_size.x <= 0.0 or view_size.y <= 0.0:
		return
	var safe_rect := _safe_view_rect(view_size)
	var design_fit := minf(safe_rect.size.x / DESIGN_SIZE.x, safe_rect.size.y / DESIGN_SIZE.y)
	main_camera.rotation = 0.0
	main_camera.zoom = Vector2.ONE * maxf(design_fit, 0.05)
	camera_center = DESIGN_SIZE * 0.5 - (safe_rect.get_center() - view_size * 0.5) / maxf(design_fit, 0.05)
	main_camera.position = camera_center
	if hud_root != null:
		_layout_hud(view_size, false)
		_layout_tutorial(view_size, false)
		if p1_score_label != null:
			_update_hud()

func _safe_view_rect(view_size: Vector2) -> Rect2:
	var safe_area := DisplayServer.get_display_safe_area()
	var display_size := DisplayServer.screen_get_size()
	if display_size.x <= 0 or display_size.y <= 0 or safe_area.size.x <= 0 or safe_area.size.y <= 0:
		return Rect2(Vector2.ZERO, view_size)
	var scale_to_view := view_size / Vector2(display_size)
	return Rect2(Vector2(safe_area.position) * scale_to_view,
		Vector2(safe_area.size) * scale_to_view)

func _layout_hud(view_size: Vector2, landscape: bool) -> void:
	var safe_rect := _safe_view_rect(view_size)
	var reference := Vector2(1920, 1080) if landscape else DESIGN_SIZE
	var scale_ui := minf(safe_rect.size.x / reference.x, safe_rect.size.y / reference.y)
	var canvas_size := reference * scale_ui
	var origin := safe_rect.position + (safe_rect.size - canvas_size) * 0.5
	hud_root.position = Vector2.ZERO
	hud_root.size = view_size
	top_bar.position = origin
	top_bar.size = Vector2(canvas_size.x, 112.0 * scale_ui if landscape else 126.0 * scale_ui)

	if landscape:
		score_card_p1.position = origin + Vector2(16, 6) * scale_ui
		score_card_p1.size = Vector2(278, 44) * scale_ui
		score_card_p2.position = origin + Vector2(16, 61) * scale_ui
		score_card_p2.size = Vector2(278, 44) * scale_ui
		_layout_label(p1_score_value, Rect2(origin + Vector2(22, 5) * scale_ui,
			Vector2(76, 42) * scale_ui), roundi(26 * scale_ui))
		_layout_label(p2_score_value, Rect2(origin + Vector2(22, 60) * scale_ui,
			Vector2(76, 42) * scale_ui), roundi(26 * scale_ui))
		_layout_label(p1_score_label, Rect2(origin + Vector2(102, 5) * scale_ui,
			Vector2(181, 42) * scale_ui), roundi(19 * scale_ui))
		_layout_label(p2_score_label, Rect2(origin + Vector2(102, 60) * scale_ui,
			Vector2(181, 42) * scale_ui), roundi(19 * scale_ui))
		top_info_card.position = origin + Vector2(315, 5) * scale_ui
		top_info_card.size = Vector2(1425, 102) * scale_ui
		_layout_label(turn_info_label, Rect2(origin + Vector2(335, 7) * scale_ui,
			Vector2(1385, 42) * scale_ui), roundi(22 * scale_ui))
		_layout_label(status_label, Rect2(origin + Vector2(335, 50) * scale_ui,
			Vector2(1385, 36) * scale_ui), roundi(18 * scale_ui))
		goal_meter_bg.position = origin + Vector2(330, 96) * scale_ui
		goal_meter_bg.size = Vector2(250, 9) * scale_ui
		menu_button.position = origin + Vector2(1760, 13) * scale_ui
		menu_button.size = Vector2(135, 78) * scale_ui
		_layout_label(banner_label, Rect2(origin + Vector2(500, 430) * scale_ui,
			Vector2(920, 120) * scale_ui), roundi(48 * scale_ui))
		_layout_label(toast_label, Rect2(origin + Vector2(240, 1010) * scale_ui,
			Vector2(1440, 50) * scale_ui), roundi(20 * scale_ui))
	else:
		score_card_p1.position = origin + Vector2(12, 5) * scale_ui
		score_card_p1.size = Vector2(292, 53) * scale_ui
		score_card_p2.position = origin + Vector2(12, 66) * scale_ui
		score_card_p2.size = Vector2(292, 53) * scale_ui
		_layout_label(p1_score_value, Rect2(origin + Vector2(20, 5) * scale_ui,
			Vector2(82, 51) * scale_ui), roundi(27 * scale_ui))
		_layout_label(p2_score_value, Rect2(origin + Vector2(20, 66) * scale_ui,
			Vector2(82, 51) * scale_ui), roundi(27 * scale_ui))
		_layout_label(p1_score_label, Rect2(origin + Vector2(108, 5) * scale_ui,
			Vector2(184, 51) * scale_ui), roundi(20 * scale_ui))
		_layout_label(p2_score_label, Rect2(origin + Vector2(108, 66) * scale_ui,
			Vector2(184, 51) * scale_ui), roundi(20 * scale_ui))
		top_info_card.position = origin + Vector2(310, 5) * scale_ui
		top_info_card.size = Vector2(640, 114) * scale_ui
		_layout_label(turn_info_label, Rect2(origin + Vector2(326, 8) * scale_ui,
			Vector2(608, 41) * scale_ui), roundi(29 * scale_ui))
		_layout_label(status_label, Rect2(origin + Vector2(326, 49) * scale_ui,
			Vector2(608, 38) * scale_ui), roundi(22 * scale_ui))
		goal_meter_bg.position = origin + Vector2(315, 101) * scale_ui
		goal_meter_bg.size = Vector2(240, 9) * scale_ui
		menu_button.position = origin + Vector2(968, 18) * scale_ui
		menu_button.size = Vector2(94, 82) * scale_ui
		_layout_label(banner_label, Rect2(origin + Vector2(120, 890) * scale_ui,
			Vector2(840, 120) * scale_ui), roundi(48 * scale_ui))
		_layout_label(toast_label, Rect2(origin + Vector2(60, 1820) * scale_ui,
			Vector2(960, 60) * scale_ui), roundi(20 * scale_ui))
	goal_meter.position = goal_meter_bg.position
	goal_meter.size.y = goal_meter_bg.size.y
	menu_button.add_theme_font_size_override("font_size", roundi(20 * scale_ui))
	_layout_menu(view_size, landscape)
	_layout_victory(view_size)
	_layout_pause(view_size)

func _layout_victory(view_size: Vector2) -> void:
	if victory_overlay == null:
		return
	victory_overlay.position = Vector2.ZERO
	victory_overlay.size = view_size
	var safe_rect := _safe_view_rect(view_size)
	var ui_scale := minf(minf(safe_rect.size.x / 720.0, safe_rect.size.y / 560.0), 1.0)
	var panel_size := Vector2(680, 540) * ui_scale
	victory_panel.position = safe_rect.position + (safe_rect.size - panel_size) * 0.5
	victory_panel.size = panel_size
	victory_cup.position = Vector2(30, 24) * ui_scale
	victory_cup.size = Vector2(620, 72) * ui_scale
	victory_cup.add_theme_font_size_override("font_size", roundi(52 * ui_scale))
	victory_title.position = Vector2(28, 100) * ui_scale
	victory_title.size = Vector2(624, 76) * ui_scale
	victory_title.add_theme_font_size_override("font_size", roundi(38 * ui_scale))
	victory_summary.position = Vector2(34, 184) * ui_scale
	victory_summary.size = Vector2(612, 172) * ui_scale
	victory_summary.add_theme_font_size_override("font_size", roundi(20 * ui_scale))
	victory_replay_button.position = Vector2(45, 400) * ui_scale
	victory_replay_button.size = Vector2(280, 72) * ui_scale
	victory_menu_button.position = Vector2(355, 400) * ui_scale
	victory_menu_button.size = Vector2(280, 72) * ui_scale
	victory_replay_button.add_theme_font_size_override("font_size", roundi(22 * ui_scale))
	victory_menu_button.add_theme_font_size_override("font_size", roundi(22 * ui_scale))

func _layout_pause(view_size: Vector2) -> void:
	if pause_overlay == null:
		return
	pause_overlay.position = Vector2.ZERO
	pause_overlay.size = view_size
	var safe_rect := _safe_view_rect(view_size)
	var ui_scale := minf(minf(safe_rect.size.x / 720.0, safe_rect.size.y / 660.0), 1.0)
	var panel_size := Vector2(620, 620) * ui_scale
	pause_panel.position = safe_rect.position + (safe_rect.size - panel_size) * 0.5
	pause_panel.size = panel_size
	pause_title.position = Vector2(30, 20) * ui_scale
	pause_title.size = Vector2(560, 66) * ui_scale
	pause_title.add_theme_font_size_override("font_size", roundi(34 * ui_scale))
	pause_resume_button.position = Vector2(48, 96) * ui_scale
	pause_resume_button.size = Vector2(524, 66) * ui_scale
	pause_menu_button.position = Vector2(48, 174) * ui_scale
	pause_menu_button.size = Vector2(524, 64) * ui_scale
	bracket_scroll.position = Vector2(42, 260) * ui_scale
	bracket_scroll.size = Vector2(536, 330) * ui_scale
	bracket_label.position = Vector2.ZERO
	bracket_label.custom_minimum_size = Vector2(0, maxf(330.0, tournament_size * (42.0 if tournament_size == 48 else 22.0)) * ui_scale)
	bracket_label.add_theme_font_size_override("font_size", roundi(16 * ui_scale))
	pause_resume_button.add_theme_font_size_override("font_size", roundi(23 * ui_scale))
	pause_menu_button.add_theme_font_size_override("font_size", roundi(22 * ui_scale))

func _layout_menu(view_size: Vector2, _landscape: bool) -> void:
	menu_overlay.position = Vector2.ZERO
	menu_overlay.size = view_size
	var safe_rect := _safe_view_rect(view_size)
	var panel_ref := Vector2(860, 820)
	var panel_scale := clampf(minf((safe_rect.size.x - 32) / panel_ref.x,
		(safe_rect.size.y - 32) / panel_ref.y), 0.25, 1.0)
	var panel_size := panel_ref * panel_scale
	menu_panel.position = safe_rect.position + (safe_rect.size - panel_size) * 0.5
	menu_panel.size = panel_size
	_layout_label(menu_kicker, _scaled_rect(Rect2(Vector2(36, 16), Vector2(panel_ref.x - 72, 28)), panel_scale), roundi(15 * panel_scale))
	_layout_label(menu_title, _scaled_rect(Rect2(Vector2(36, 40), Vector2(panel_ref.x - 72, 68)), panel_scale), roundi(48 * panel_scale))
	_layout_label(menu_hint, _scaled_rect(Rect2(Vector2(36, 108), Vector2(panel_ref.x - 72, 34)), panel_scale), roundi(18 * panel_scale))
	_layout_label(menu_emblem, _scaled_rect(Rect2(Vector2(36, 142), Vector2(panel_ref.x - 72, 46)), panel_scale), roundi(32 * panel_scale))
	_layout_label(rank_label, _scaled_rect(Rect2(Vector2(92, 140), Vector2(430, 25)), panel_scale), roundi(17 * panel_scale))
	_layout_label(quest_label, _scaled_rect(Rect2(Vector2(92, 164), Vector2(640, 24)), panel_scale), roundi(14 * panel_scale))
	rank_progress.position = Vector2(panel_ref.x - 206, 146) * panel_scale
	rank_progress.size = Vector2(112, 14) * panel_scale
	menu_accent.position = Vector2(72, 198) * panel_scale
	menu_accent.size = Vector2(panel_ref.x - 144, 2) * panel_scale
	var tab_gap := 8.0
	var tab_width := (panel_ref.x - 144.0 - 3.0 * tab_gap) / 4.0
	for i in range(menu_tab_buttons.size()):
		menu_tab_buttons[i].position = Vector2(72 + i * (tab_width + tab_gap), 212) * panel_scale
		menu_tab_buttons[i].size = Vector2(tab_width, 48) * panel_scale
		menu_tab_buttons[i].add_theme_font_size_override("font_size", roundi(15 * panel_scale))
	menu_row_panels[0].position = Vector2(76, 274) * panel_scale
	menu_row_panels[0].size = Vector2(panel_ref.x - 152, 58) * panel_scale
	menu_row_panels[1].position = Vector2(76, 342) * panel_scale
	menu_row_panels[1].size = Vector2(panel_ref.x - 152, 58) * panel_scale
	_layout_label(move_count_label, _scaled_rect(Rect2(Vector2((panel_ref.x - 470) * 0.5, 275), Vector2(470, 56)), panel_scale), roundi(22 * panel_scale))
	moves_down_button.position = Vector2(98, 274) * panel_scale
	moves_down_button.size = Vector2(88, 58) * panel_scale
	moves_up_button.position = Vector2(panel_ref.x - 186, 274) * panel_scale
	moves_up_button.size = Vector2(88, 58) * panel_scale
	_layout_label(score_target_label, _scaled_rect(Rect2(Vector2((panel_ref.x - 360) * 0.5, 343), Vector2(360, 56)), panel_scale), roundi(22 * panel_scale))
	score_down_button.position = Vector2(98, 342) * panel_scale
	score_down_button.size = Vector2(88, 58) * panel_scale
	score_up_button.position = Vector2(panel_ref.x - 186, 342) * panel_scale
	score_up_button.size = Vector2(88, 58) * panel_scale
	for control in [moves_down_button, moves_up_button, score_down_button, score_up_button]:
		control.add_theme_font_size_override("font_size", roundi(30 * panel_scale))
	_layout_label(vs_ai_button, _scaled_rect(Rect2(Vector2(86, 414), Vector2(panel_ref.x - 172, 54)), panel_scale), roundi(18 * panel_scale))
	_layout_label(ai_difficulty_button, _scaled_rect(Rect2(Vector2(86, 476), Vector2(panel_ref.x - 172, 54)), panel_scale), roundi(18 * panel_scale))
	_layout_label(professional_button, _scaled_rect(Rect2(Vector2(86, 544), Vector2(panel_ref.x - 172, 62)), panel_scale), roundi(19 * panel_scale))
	_layout_label(start_game_button, _scaled_rect(Rect2(Vector2(72, 626), Vector2(panel_ref.x - 144, 62)), panel_scale), roundi(22 * panel_scale))
	_layout_label(quick_game_button, _scaled_rect(Rect2(Vector2(86, 698), Vector2(panel_ref.x - 172, 54)), panel_scale), roundi(18 * panel_scale))
	_layout_label(practice_button, _scaled_rect(Rect2(Vector2(86, 758), Vector2(panel_ref.x - 172, 48)), panel_scale), roundi(17 * panel_scale))
	_layout_label(surface_cycle_button, _scaled_rect(Rect2(Vector2(86, 258), Vector2(panel_ref.x - 172, 48)), panel_scale), roundi(17 * panel_scale))
	_layout_label(net_style_button, _scaled_rect(Rect2(Vector2(86, 314), Vector2(panel_ref.x - 172, 48)), panel_scale), roundi(17 * panel_scale))
	sfx_volume_label.position = Vector2(96, 370) * panel_scale
	sfx_volume_label.size = Vector2(panel_ref.x - 192, 24) * panel_scale
	sfx_volume_label.add_theme_font_size_override("font_size", roundi(15 * panel_scale))
	sfx_volume_slider.position = Vector2(96, 394) * panel_scale
	sfx_volume_slider.size = Vector2(panel_ref.x - 192, 24) * panel_scale
	_layout_label(sound_test_button, _scaled_rect(Rect2(Vector2(86, 430), Vector2(panel_ref.x - 172, 48)), panel_scale), roundi(16 * panel_scale))
	_layout_label(haptics_button, _scaled_rect(Rect2(Vector2(86, 484), Vector2(panel_ref.x - 172, 48)), panel_scale), roundi(16 * panel_scale))
	_layout_label(reduced_motion_button, _scaled_rect(Rect2(Vector2(86, 538), Vector2(panel_ref.x - 172, 48)), panel_scale), roundi(16 * panel_scale))
	_layout_label(colorblind_button, _scaled_rect(Rect2(Vector2(86, 592), Vector2(panel_ref.x - 172, 48)), panel_scale), roundi(16 * panel_scale))
	_layout_label(progress_label, _scaled_rect(Rect2(Vector2(72, 278), Vector2(panel_ref.x - 144, 180)), panel_scale), roundi(21 * panel_scale))
	_layout_label(achievement_label, _scaled_rect(Rect2(Vector2(72, 470), Vector2(panel_ref.x - 144, 200)), panel_scale), roundi(20 * panel_scale))
	_layout_label(daily_challenge_button, _scaled_rect(Rect2(Vector2(86, 692), Vector2(panel_ref.x - 172, 58)), panel_scale), roundi(17 * panel_scale))
	_layout_label(tournament_kind_button, _scaled_rect(Rect2(Vector2(86, 280), Vector2(panel_ref.x - 172, 58)), panel_scale), roundi(18 * panel_scale))
	_layout_label(tournament_size_button, _scaled_rect(Rect2(Vector2(86, 348), Vector2(panel_ref.x - 172, 58)), panel_scale), roundi(18 * panel_scale))
	_layout_label(tournament_human_count_button, _scaled_rect(Rect2(Vector2(86, 416), Vector2(panel_ref.x - 172, 50)), panel_scale), roundi(16 * panel_scale))
	var team_gap := 12.0
	var team_width := (panel_ref.x - 184 - team_gap) * 0.5
	for i in range(4):
		var control: Button = [tournament_team1_button, tournament_team2_button, tournament_team3_button, tournament_team4_button][i]
		var row := floori(float(i) / 2.0)
		var col := i % 2
		control.position = Vector2(86 + col * (team_width + team_gap), 474 + row * 56) * panel_scale
		control.size = Vector2(team_width, 48) * panel_scale
		control.add_theme_font_size_override("font_size", roundi(15 * panel_scale))
	_layout_label(tournament_start_button, _scaled_rect(Rect2(Vector2(86, 590), Vector2(panel_ref.x - 172, 62)), panel_scale), roundi(18 * panel_scale))
	menu_title.text = "سه‌توپ"
	_update_move_count_label()

func _layout_tutorial(view_size: Vector2, landscape: bool) -> void:
	if tutorial_overlay == null:
		return
	tutorial_overlay.position = Vector2.ZERO
	tutorial_overlay.size = view_size
	var safe_rect := _safe_view_rect(view_size)
	var panel_ref := Vector2(980, 720) if landscape else Vector2(860, 820)
	var panel_scale := clampf(minf(safe_rect.size.x / panel_ref.x, safe_rect.size.y / panel_ref.y), 0.25, 1.0)
	var panel_size := panel_ref * panel_scale
	tutorial_panel.position = safe_rect.position + (safe_rect.size - panel_size) * 0.5
	tutorial_panel.size = panel_size
	tutorial_title.position = Vector2(36, 34) * panel_scale
	tutorial_title.size = Vector2(panel_ref.x - 72, 68) * panel_scale
	tutorial_title.add_theme_font_size_override("font_size", roundi(38 * panel_scale))
	tutorial_text.position = Vector2(54, 118) * panel_scale
	tutorial_text.size = Vector2(panel_ref.x - 108, panel_ref.y - 300) * panel_scale
	tutorial_text.add_theme_font_size_override("font_size", roundi(22 * panel_scale))
	tutorial_guide_demo.position = Vector2(36, panel_ref.y - 160) * panel_scale
	tutorial_guide_demo.size = Vector2(panel_ref.x - 72, 52) * panel_scale
	tutorial_guide_demo.add_theme_font_size_override("font_size", roundi(24 * panel_scale))
	tutorial_continue_button.position = Vector2(72, panel_ref.y - 92) * panel_scale
	tutorial_continue_button.size = Vector2(panel_ref.x - 144, 66) * panel_scale
	tutorial_continue_button.add_theme_font_size_override("font_size", roundi(22 * panel_scale))

func _surface_move_bonus() -> int:
	return 1 if SURFACE_DAMPING[selected_surface] >= 2.5 else 0

func _minimum_configured_moves() -> int:
	return MIN_MOVES_PER_TURN

func _professional_move_cap() -> int:
	var damping: float = SURFACE_DAMPING[selected_surface]
	if damping <= 1.5:
		return 2
	if damping >= 2.5:
		return 4
	return 3

func _load_winning_score() -> void:
	var settings := ConfigFile.new()
	if settings.load(USER_SETTINGS_PATH) == OK:
		winning_score = clampi(settings.get_value("game", "winning_score", DEFAULT_WINNING_SCORE),
			MIN_WINNING_SCORE, MAX_WINNING_SCORE)
		selected_surface = clampi(settings.get_value("game", "surface", 3), 0, SURFACE_IDS.size() - 1)
		tournament_kind = clampi(settings.get_value("game", "tournament_kind", 0), 0, 1)
		var saved_teams: Array = settings.get_value("game", "teams", [0, 1])
		if saved_teams.size() >= 2:
			tournament_team_indices.clear()
			for i in range(4):
				tournament_team_indices.append(clampi(int(saved_teams[i]) if i < saved_teams.size() else i, 0, _tournament_team_pool().size() - 1))
		var saved_human_count: int = int(settings.get_value("game", "tournament_human_players", 1))
		tournament_human_players = clampi(saved_human_count, 1, 4)
		tournament_size = _normalize_tournament_size(int(settings.get_value("game", "tournament_size", 4)))
		tournament_saved_available = bool(settings.get_value("cup", "active", false))
		_load_saved_tournament_progress()
		selected_net_style = clampi(settings.get_value("game", "net_style", 0), 0, 4)
		vs_ai = settings.get_value("game", "vs_ai", false)
		ai_difficulty = clampi(settings.get_value("game", "ai_difficulty", 2), 1, 3)
		settings_daily_won_date = settings.get_value("progress", "daily_won_date", "")
		theme_index = clampi(settings.get_value("accessibility", "theme", 0), 0, 3)
		haptics_enabled = settings.get_value("accessibility", "haptics", true)
		reduced_motion = settings.get_value("accessibility", "reduced_motion", false)
		colorblind_palette = settings.get_value("accessibility", "colorblind", false)
		sfx_volume = clampf(settings.get_value("audio", "sfx_volume", 0.75), 0.0, 1.0)
		var saved_stats: Dictionary = settings.get_value("progress", "stats", {})
		for key in stats:
			stats[key] = int(saved_stats.get(key, stats[key]))
		var saved_achievements: Array = settings.get_value("progress", "achievements", [])
		unlocked_achievements.clear()
		for achievement in saved_achievements:
			unlocked_achievements.append(str(achievement))

func _load_saved_tournament_progress() -> bool:
	var settings := ConfigFile.new()
	if settings.load(USER_SETTINGS_PATH) != OK or not bool(settings.get_value("cup", "active", false)):
		tournament_saved_available = false
		return false
	tournament_kind = clampi(settings.get_value("cup", "kind", tournament_kind), 0, 1)
	tournament_size = _normalize_tournament_size(int(settings.get_value("cup", "size", tournament_size)))
	tournament_round = maxi(1, int(settings.get_value("cup", "round", 1)))
	tournament_match = maxi(1, int(settings.get_value("cup", "match", 1)))
	tournament_human_players = clampi(int(settings.get_value("cup", "human_players", tournament_human_players)), 1, 4)
	tournament_pair_index = maxi(0, int(settings.get_value("cup", "pair_index", 0)))
	var saved_entrants: Array = settings.get_value("cup", "entrants", [])
	tournament_entrants.clear()
	for team in saved_entrants:
		tournament_entrants.append(str(team))
	var saved_round_winners: Array = settings.get_value("cup", "round_winners", [])
	tournament_round_winners.clear()
	for team in saved_round_winners:
		tournament_round_winners.append(str(team))
	var saved_current_teams: Array = settings.get_value("cup", "current_teams", [])
	tournament_current_teams.clear()
	for team in saved_current_teams:
		tournament_current_teams.append(str(team))
	var saved_human_teams: Array = settings.get_value("cup", "human_teams", [])
	tournament_human_teams.clear()
	for team in saved_human_teams:
		tournament_human_teams.append(str(team))
	var saved_remaining: Array = settings.get_value("cup", "remaining", [])
	tournament_remaining.clear()
	for team in saved_remaining:
		tournament_remaining.append(str(team))
	var saved_wins: Array = settings.get_value("cup", "wins", [0, 0])
	if saved_wins.size() >= 2:
		tournament_wins = [int(saved_wins[0]), int(saved_wins[1])]
	tournament_opponent = str(settings.get_value("cup", "opponent", ""))
	tournament_champion = str(settings.get_value("cup", "champion", ""))
	var saved_log: Array = settings.get_value("cup", "log", [])
	tournament_log.clear()
	for item in saved_log:
		tournament_log.append(str(item))
	tournament_results.clear()
	var saved_results: Array = settings.get_value("cup", "results", [])
	for result in saved_results:
		if result is Dictionary:
			tournament_results.append(result.duplicate(true))
	tournament_awaiting_round_advance = bool(settings.get_value("cup", "awaiting_round_advance", false))
	var saved_teams: Array = settings.get_value("cup", "team_indices", tournament_team_indices)
	if saved_teams.size() >= 2:
		tournament_team_indices.clear()
		for i in range(4):
			tournament_team_indices.append(clampi(int(saved_teams[i]) if i < saved_teams.size() else i, 0, _tournament_team_pool().size() - 1))
	if tournament_current_teams.is_empty() and not tournament_remaining.is_empty():
		tournament_current_teams = [tournament_remaining[0], tournament_opponent if tournament_opponent != "" else tournament_remaining[1]]
	if tournament_human_teams.is_empty():
		for i in range(tournament_human_players):
			tournament_human_teams.append(str(_tournament_team_pool()[tournament_team_indices[i]]))
	var saved_scores: Array = settings.get_value("cup", "scores", [0, 0])
	if saved_scores.size() >= 2:
		tournament_resume_scores = [int(saved_scores[0]), int(saved_scores[1])]
	selected_surface = clampi(settings.get_value("cup", "surface", selected_surface), 0, SURFACE_IDS.size() - 1)
	tournament_saved_available = not tournament_remaining.is_empty()
	tournament_resume_pending = tournament_saved_available
	return tournament_saved_available

func _save_tournament_progress(active: bool) -> void:
	var settings := ConfigFile.new()
	settings.load(USER_SETTINGS_PATH)
	settings.set_value("cup", "active", active and not tournament_remaining.is_empty())
	if active and not tournament_remaining.is_empty():
		settings.set_value("cup", "kind", tournament_kind)
		settings.set_value("cup", "size", tournament_size)
		settings.set_value("cup", "round", tournament_round)
		settings.set_value("cup", "match", tournament_match)
		settings.set_value("cup", "human_players", tournament_human_players)
		settings.set_value("cup", "human_teams", tournament_human_teams)
		settings.set_value("cup", "round_winners", tournament_round_winners)
		settings.set_value("cup", "pair_index", tournament_pair_index)
		settings.set_value("cup", "current_teams", tournament_current_teams)
		settings.set_value("cup", "remaining", tournament_remaining)
		settings.set_value("cup", "entrants", tournament_entrants)
		settings.set_value("cup", "scores", scores)
		settings.set_value("cup", "surface", selected_surface)
		settings.set_value("cup", "wins", tournament_wins)
		settings.set_value("cup", "opponent", tournament_opponent)
		settings.set_value("cup", "champion", tournament_champion)
		settings.set_value("cup", "log", tournament_log)
		settings.set_value("cup", "results", tournament_results)
		settings.set_value("cup", "awaiting_round_advance", tournament_awaiting_round_advance)
		settings.set_value("cup", "team_indices", tournament_team_indices)
	tournament_saved_available = active and not tournament_remaining.is_empty()
	settings.save(USER_SETTINGS_PATH)

func _save_winning_score() -> void:
	var settings := ConfigFile.new()
	settings.load(USER_SETTINGS_PATH)
	var saved_game_settings: Dictionary = daily_saved_settings if daily_challenge else {}
	settings.set_value("game", "winning_score", int(saved_game_settings.get("winning_score", winning_score)))
	settings.set_value("game", "surface", int(saved_game_settings.get("surface", selected_surface)))
	settings.set_value("game", "tournament_kind", tournament_kind)
	settings.set_value("game", "teams", tournament_team_indices)
	settings.set_value("game", "tournament_size", tournament_size)
	settings.set_value("game", "tournament_human_players", tournament_human_players)
	settings.set_value("game", "net_style", selected_net_style)
	settings.set_value("game", "vs_ai", bool(saved_game_settings.get("vs_ai", vs_ai)))
	settings.set_value("game", "ai_difficulty", int(saved_game_settings.get("ai_difficulty", ai_difficulty)))
	settings.set_value("audio", "sfx_volume", sfx_volume)
	settings.set_value("accessibility", "haptics", haptics_enabled)
	settings.set_value("accessibility", "reduced_motion", reduced_motion)
	settings.set_value("accessibility", "colorblind", colorblind_palette)
	settings.set_value("accessibility", "theme", theme_index)
	settings.set_value("progress", "stats", stats)
	settings.set_value("progress", "achievements", unlocked_achievements)
	settings.set_value("progress", "daily_won_date", settings_daily_won_date)
	settings.save(USER_SETTINGS_PATH)

func _tournament_team_pool() -> Array:
	return CLUB_TEAMS if tournament_kind == 1 else NATIONAL_TEAMS

func _player_display_name(player_idx: int) -> String:
	if tournament_mode:
		var pool := _tournament_team_pool()
		if player_idx == 1:
			if tournament_current_teams.size() >= 2:
				return tournament_current_teams[0]
			return tournament_remaining[0] if not tournament_remaining.is_empty() else pool[tournament_team_indices[0]]
		if tournament_current_teams.size() >= 2:
			return tournament_current_teams[1]
		return tournament_opponent if tournament_opponent != "" else pool[tournament_team_indices[1]]
	if vs_ai and player_idx == 2:
		return "هوش مصنوعی"
	return "بازیکن %s" % _fa(player_idx)

func _team_color_for_name(team_name: String) -> Color:
	var club_palette := {
		"پرسپولیس": "#d62e3d", "استقلال": "#1478c9", "تراکتور": "#d32332", "سپاهان": "#d6ae20",
		"استون ویلا": "#74263a", "اورتون": "#174c9c", "سویا": "#d72c3d", "رئال سوسیداد": "#1c5ba7",
		"اتلتیک بیلبائو": "#d5273d", "رئال بتیس": "#16834d", "والنسیا": "#f6f3e9", "آتالانتا": "#153b72",
		"لاتزیو": "#75c8e7", "فاینورد": "#d62d3e", "موناکو": "#d92a3b", "لیل": "#d52e3f",
		"آرسنال": "#d7193f", "چلسی": "#1259a8", "لیورپول": "#c82335", "منچسترسیتی": "#71c6e8",
		"منچستریونایتد": "#d52537", "تاتنهام": "#17284c", "نیوکاسل یونایتد": "#20262d",
		"بارسلونا": "#a31848", "رئال مادرید": "#315a9a", "اتلتیکو مادرید": "#c82d41",
		"یوونتوس": "#27282d", "اینترمیلان": "#1455a0", "آث میلان": "#c92c3c", "ناپولی": "#58b8dc", "آ اس رم": "#8c2439",
		"بایرن مونیخ": "#cc2539", "بروسیا دورتموند": "#d4b91e", "بایر لورکوزن": "#bc2333", "لایپزیگ": "#d62139",
		"پاری‌سن‌ژرمن": "#193368", "مارسی": "#58b6dc", "لیون": "#182d65", "آژاکس": "#d02a3b", "پی‌اس‌وی آیندهوون": "#c92b3d",
		"بنفیکا": "#ca2739", "پورتو": "#1763ad", "اسپورتینگ": "#16834d", "گالاتاسرای": "#cb3340",
		"فنرباغچه": "#1e56a5", "سلتیک": "#168553", "النصر": "#d7bd25", "اینتر میامی": "#e77a9c"
	}
	if club_palette.has(team_name):
		return Color(club_palette[team_name])
	var country_palette := {
		"ایران": "#16824a", "ژاپن": "#cc2435", "کرهٔ جنوبی": "#c83245", "استرالیا": "#163b79", "عربستان": "#168151",
		"قطر": "#812242", "عراق": "#d72839", "امارات": "#16834e", "ازبکستان": "#2387bd", "چین": "#d8293e",
		"اندونزی": "#d92c3b", "تایلند": "#d52d40", "ویتنام": "#d8293e", "فرانسه": "#183d78", "اسپانیا": "#d73339",
		"آلمان": "#242424", "انگلیس": "#f8f6f0", "پرتغال": "#16804c", "هلند": "#d82c3f", "ایتالیا": "#188457",
		"بلژیک": "#242424", "کرواسی": "#d52d3e", "دانمارک": "#d32b3a", "سوئیس": "#d72f3d", "اتریش": "#d52f3d",
		"لهستان": "#f9f6ee", "ترکیه": "#d62c3c", "اوکراین": "#3189d0", "سوئد": "#2466ad", "نروژ": "#d62e3c",
		"اسکاتلند": "#24549c", "ولز": "#d92c3e", "صربستان": "#d63242", "چک": "#f8f5ed", "یونان": "#2862a9",
		"برزیل": "#16804b", "آرژانتین": "#79c9e8", "اروگوئه": "#69bce0", "کلمبیا": "#e8c833", "شیلی": "#f8f5ed",
		"اکوادور": "#e5c338", "پرو": "#d52d3f", "پاراگوئه": "#d52e3d", "مراکش": "#c72b40", "سنگال": "#168451",
		"مصر": "#d83140", "نیجریه": "#16804d", "غنا": "#d82d3c", "الجزایر": "#16814e", "تونس": "#d72e3d",
		"ساحل عاج": "#ee8a38", "کامرون": "#16804d", "آفریقای جنوبی": "#168451", "آمریکا": "#d52e3d",
		"مکزیک": "#16804d", "کانادا": "#d62e3d", "کاستاریکا": "#24569c"
	}
	return Color(country_palette.get(team_name, "#526b7a"))

func _team_secondary_color(team_name: String) -> Color:
	var accents := {
		"پرسپولیس": "#f6eee5", "استقلال": "#f5f8fc", "تراکتور": "#f4f3ef", "سپاهان": "#202a35",
		"بارسلونا": "#153c75", "رئال مادرید": "#d6b452", "اینترمیلان": "#202431", "آث میلان": "#202126",
		"بایرن مونیخ": "#2864a0", "بروسیا دورتموند": "#24272c", "آ اس رم": "#e4a938", "النصر": "#194a91",
		"اینتر میامی": "#24232b", "فنرباغچه": "#1e56a5", "گالاتاسرای": "#e0ad32", "یوونتوس": "#f7f6f0"
	}
	if accents.has(team_name):
		return Color(accents[team_name])
	return Color("#f4eee2")

func _player_team_color(player_idx: int) -> Color:
	if not tournament_mode:
		if colorblind_palette:
			return Color("#0072B2") if player_idx == 1 else Color("#E69F00")
		return Color("#3799d0") if player_idx == 1 else Color("#d95560")
	return _team_color_for_name(_player_display_name(player_idx))

func _club_logo_asset_path(team_name: String) -> String:
	var filename: String = str(CLUB_LOGO_ASSETS.get(team_name, ""))
	return "res://preview/assets/club-crests/%s" % filename if filename != "" else ""

func _national_logo_asset_path(team_name: String) -> String:
	var filename: String = str(NATIONAL_LOGO_ASSETS.get(team_name, ""))
	return "res://preview/assets/national-crests/%s" % filename if filename != "" else ""

func _team_logo_asset_path(team_name: String) -> String:
	return _national_logo_asset_path(team_name) if tournament_kind == 0 else _club_logo_asset_path(team_name)

func _team_display_mark(team_name: String) -> String:
	if tournament_kind == 0:
		return str(NATIONAL_FLAG_EMOJI.get(team_name, team_name.substr(0, 1)))
	return team_name.substr(0, 1)

func _player_mark_text(player_idx: int) -> String:
	if tournament_mode:
		return _team_display_mark(_player_display_name(player_idx))
	if vs_ai and player_idx == 2:
		return "ا"
	return _fa(player_idx)

func _team_mark_color(player_idx: int) -> Color:
	if tournament_mode and _team_color_for_name(_player_display_name(player_idx)).get_luminance() > 0.68:
		return Color("#17222c")
	return Color.WHITE

func _refresh_tournament_menu() -> void:
	if surface_cycle_button == null:
		return
	surface_cycle_button.text = "زمین مسابقه: %s" % SURFACE_NAMES[selected_surface]
	var net_names := ["کلاسیک", "توری فلزی · داخل قاب", "رنگ تیم", "کاغذ چین‌خورده", "تور نرم و ارتعاشی"]
	net_style_button.text = "تور دروازه: %s" % net_names[selected_net_style]
	tournament_kind_button.text = "رقابت: جام باشگاه‌ها" if tournament_kind == 1 else "رقابت: جام ملت‌ها"
	tournament_human_players = clampi(tournament_human_players, 1, 4)
	while tournament_team_indices.size() < 4:
		tournament_team_indices.append(tournament_team_indices.size())
	var team_pool := _tournament_team_pool()
	var used_indices: Array[int] = []
	for i in range(tournament_human_players):
		tournament_team_indices[i] = posmod(tournament_team_indices[i], team_pool.size())
		while used_indices.has(tournament_team_indices[i]):
			tournament_team_indices[i] = (tournament_team_indices[i] + 1) % team_pool.size()
		used_indices.append(tournament_team_indices[i])
	if tournament_size < tournament_human_players:
		tournament_size = 4
	tournament_size = _normalize_tournament_size(tournament_size)
	tournament_size_button.text = ("جام جهانی · %s تیم" if tournament_size == 48 else "تعداد تیم‌ها: %s") % _fa(tournament_size)
	tournament_human_count_button.text = "شرکت‌کنندگان انسانی: %s · لمس برای تغییر" % _fa(tournament_human_players)
	vs_ai_button.text = "🤖 مقابل هوش مصنوعی" if vs_ai else "👤 دو نفره"
	ai_difficulty_button.text = "قدرت حریف: %s" % ["آسان", "معمولی", "سخت"][ai_difficulty - 1]
	var teams := _tournament_team_pool()
	var team_buttons: Array[Button] = [tournament_team1_button, tournament_team2_button, tournament_team3_button, tournament_team4_button]
	for i in range(team_buttons.size()):
		var team_name: String = teams[tournament_team_indices[i]]
		var logo_path := _team_logo_asset_path(team_name)
		var logo_texture: Texture2D
		if not logo_path.is_empty():
			logo_texture = load(logo_path) as Texture2D
		team_buttons[i].icon = logo_texture
		team_buttons[i].text = team_name if logo_texture != null else "%s · %s" % [_team_display_mark(team_name), team_name]
		team_buttons[i].add_theme_constant_override("icon_max_width", 30)
		team_buttons[i].visible = selected_menu_page == 1 and i < tournament_human_players
	tournament_start_button.text = ("▶ ادامهٔ جام ذخیره‌شده · " if tournament_saved_available else "🏆 جام حذفی · ") + "%s تیم · %s بازیکن · بهترین از ۳" % [_fa(tournament_size), _fa(tournament_human_players)]
	_refresh_progress_ui()

func _set_menu_tab(page: int) -> void:
	selected_menu_page = clampi(page, 0, 3)
	for i in range(menu_tab_buttons.size()):
		if i == selected_menu_page:
			_style_button(menu_tab_buttons[i], Color(0.45, 0.30, 0.13, 1.0))
		else:
			_style_button(menu_tab_buttons[i], Color(0.14, 0.16, 0.18, 1.0))
	var play_visible := selected_menu_page == 0
	var cup_visible := selected_menu_page == 1
	var arena_visible := selected_menu_page == 2
	var stats_visible := selected_menu_page == 3
	for row in menu_row_panels:
		row.visible = play_visible
	for control in [move_count_label, moves_down_button, moves_up_button, score_target_label,
			score_down_button, score_up_button, vs_ai_button, ai_difficulty_button,
			professional_button, start_game_button, quick_game_button, practice_button]:
		control.visible = play_visible
	for control in [tournament_kind_button, tournament_size_button, tournament_human_count_button,
			tournament_team1_button, tournament_team2_button, tournament_team3_button,
			tournament_team4_button, tournament_start_button]:
		control.visible = cup_visible
	_refresh_tournament_menu()
	for control in [surface_cycle_button, net_style_button, sfx_volume_slider, sfx_volume_label,
			sound_test_button, haptics_button, reduced_motion_button, colorblind_button]:
		control.visible = arena_visible
	for control in [progress_label, achievement_label, daily_challenge_button]:
		control.visible = stats_visible

func _toggle_ai_mode() -> void:
	vs_ai = not vs_ai
	_save_winning_score()
	_refresh_tournament_menu()

func _cycle_ai_difficulty() -> void:
	ai_difficulty = ai_difficulty % 3 + 1
	_save_winning_score()
	_refresh_tournament_menu()

func _available_tournament_sizes() -> Array:
	return NATIONAL_CUP_SIZES if tournament_kind == 0 else CUP_SIZES

func _normalize_tournament_size(value: int) -> int:
	var choices := _available_tournament_sizes()
	var best_size: int = choices[0]
	for candidate in choices:
		if absi(int(candidate) - value) < absi(best_size - value):
			best_size = int(candidate)
	return best_size

func _cycle_tournament_size() -> void:
	var choices := _available_tournament_sizes()
	var current_index := choices.find(_normalize_tournament_size(tournament_size))
	tournament_size = int(choices[(current_index + 1) % choices.size()])
	_refresh_tournament_menu()
	_save_winning_score()

func _tournament_total_rounds() -> int:
	return 6 if tournament_size == 48 else roundi(log(float(_normalize_tournament_size(tournament_size))) / log(2.0))

func _tournament_match_count() -> int:
	return 16 if tournament_size == 48 and tournament_round == 1 else int(tournament_remaining.size() / 2)

func _cycle_net_style() -> void:
	selected_net_style = (selected_net_style + 1) % 5
	_refresh_goal_net()
	_refresh_tournament_menu()
	_save_winning_score()


func _cycle_surface() -> void:
	selected_surface = (selected_surface + 1) % SURFACE_IDS.size()
	_update_surface_visuals()
	for ball in balls:
		ball.linear_damp = SURFACE_DAMPING[selected_surface]
	_refresh_futsal_markings()
	_refresh_tournament_menu()
	_update_move_count_label()
	_save_winning_score()

func _cycle_tournament_kind() -> void:
	tournament_kind = 1 - tournament_kind
	tournament_size = _normalize_tournament_size(tournament_size)
	tournament_team_indices = [0, 1, 2, 3]
	_save_winning_score()
	_refresh_tournament_menu()

func _cycle_tournament_team(player_idx: int) -> void:
	var teams := _tournament_team_pool()
	var candidate: int = int(tournament_team_indices[player_idx])
	for _attempt in range(teams.size()):
		candidate = (candidate + 1) % teams.size()
		var duplicate := false
		for i in range(tournament_human_players):
			if i != player_idx and tournament_team_indices[i] == candidate:
				duplicate = true
				break
		if not duplicate:
			break
	tournament_team_indices[player_idx] = candidate
	_save_winning_score()
	_refresh_tournament_menu()

func _cycle_tournament_human_players() -> void:
	tournament_human_players = tournament_human_players % 4 + 1
	if tournament_size < tournament_human_players:
		tournament_size = 4
	_refresh_tournament_menu()
	_save_winning_score()

func _on_tournament_start_pressed() -> void:
	tournament_size = _normalize_tournament_size(tournament_size)
	if tournament_saved_available and _load_saved_tournament_progress():
		if tournament_size == 48 and tournament_round == 1 and tournament_pair_index == 0 and tournament_round_winners.is_empty():
			for index in range(32, 48):
				tournament_round_winners.append(tournament_remaining[index])
		practice_mode = false
		daily_challenge = false
		professional_mode = false
		tournament_mode = true
		menu_overlay.visible = false
		tutorial_overlay.visible = false
		if not tournament_current_teams.is_empty():
			vs_ai = not (tournament_human_teams.has(tournament_current_teams[0]) and tournament_human_teams.has(tournament_current_teams[1]))
		_show_cup_intermission("advance" if tournament_awaiting_round_advance or tournament_results.is_empty() else "resume")
		return
	practice_mode = false
	daily_challenge = false
	professional_mode = false
	tournament_mode = true
	menu_overlay.visible = false
	tutorial_overlay.visible = false
	tournament_human_players = clampi(tournament_human_players, 1, 4)
	if tournament_size < tournament_human_players:
		tournament_size = 4
	tournament_wins = [0, 0]
	tournament_match = 0
	tournament_round = 1
	tournament_pair_index = 0
	tournament_round_winners.clear()
	tournament_results.clear()
	tournament_awaiting_round_advance = false
	tournament_human_teams.clear()
	tournament_current_teams.clear()
	tournament_champion = ""
	tournament_log = ["شروع جام · %s تیم · %s بازیکن انسانی" % [_fa(tournament_size), _fa(tournament_human_players)]]
	var pool := _tournament_team_pool()
	for i in range(tournament_human_players):
		tournament_human_teams.append(str(pool[tournament_team_indices[i]]))
	var remaining_pool: Array = []
	for team in pool:
		if not tournament_human_teams.has(str(team)):
			remaining_pool.append(team)
	remaining_pool.shuffle()
	tournament_remaining = tournament_human_teams.duplicate()
	while tournament_remaining.size() < tournament_size and not remaining_pool.is_empty():
		tournament_remaining.append(str(remaining_pool.pop_back()))
	tournament_entrants = tournament_remaining.duplicate()
	if tournament_size == 48:
		for index in range(32, 48):
			tournament_round_winners.append(tournament_remaining[index])
	_save_tournament_progress(true)
	_save_winning_score()
	_show_cup_intermission("advance")

func _show_cup_intermission(action: String) -> void:
	cup_intermission = true
	cup_intermission_action = action
	state_before_pause = state
	state = GameState.PAUSED
	pause_title.text = "پیش‌نمایش براکت جام" if tournament_results.is_empty() and tournament_pair_index == 0 else "براکت و مسیر جام"
	pause_resume_button.text = "شروع مسابقه" if action == "advance" and tournament_results.is_empty() else "ادامهٔ جام" if action == "advance" else "ادامهٔ مسابقه"
	pause_menu_button.text = "بازگشت به منو"
	pause_overlay.visible = true
	bracket_label.visible = true
	_refresh_tournament_bracket()
	get_tree().paused = true

func _record_tournament_result(round_number: int, match_index: int, team_a: String,
		team_b: String, winner: String, a_wins: int, b_wins: int) -> void:
	var loser := team_b if winner == team_a else team_a
	for i in range(tournament_results.size() - 1, -1, -1):
		if int(tournament_results[i].get("round", 0)) == round_number \
				and int(tournament_results[i].get("match", -1)) == match_index:
			tournament_results.remove_at(i)
	tournament_results.append({"round": round_number, "match": match_index, "a": team_a,
		"b": team_b, "winner": winner, "loser": loser, "a_wins": a_wins, "b_wins": b_wins})

func _advance_tournament_bracket() -> void:
	while tournament_mode:
		var match_count := _tournament_match_count()
		if tournament_pair_index >= match_count:
			if not tournament_awaiting_round_advance:
				tournament_awaiting_round_advance = true
				_save_tournament_progress(true)
				_show_cup_intermission("advance")
				return
			tournament_awaiting_round_advance = false
			tournament_remaining = tournament_round_winners.duplicate()
			tournament_round_winners.clear()
			tournament_pair_index = 0
			tournament_round += 1
			if tournament_remaining.size() <= 1:
				tournament_champion = tournament_remaining[0] if not tournament_remaining.is_empty() else tournament_champion
				tournament_log.append("قهرمان جام: %s" % tournament_champion)
				var human_champion := tournament_human_teams.has(tournament_champion)
				if human_champion:
					stats["cups"] = int(stats["cups"]) + 1
					_unlock_achievement("first_cup")
				_record_match_result(1 if human_champion else 2)
				_save_tournament_progress(false)
				_refresh_tournament_bracket()
				state = GameState.MATCH_OVER
				status_label.text = "%s قهرمان جام شد!" % tournament_champion
				_show_banner("قهرمان جام: %s" % tournament_champion, Color(0.3, 1.0, 0.5))
				_show_victory_screen()
				return
		var first_index := tournament_pair_index * 2
		if first_index + 1 >= tournament_remaining.size():
			var bye_team := tournament_remaining[first_index]
			tournament_round_winners.append(bye_team)
			tournament_pair_index += 1
			continue
		var team_a: String = tournament_remaining[first_index]
		var team_b: String = tournament_remaining[first_index + 1]
		var a_human := tournament_human_teams.has(team_a)
		var b_human := tournament_human_teams.has(team_b)
		if not a_human and not b_human:
			var a_wins := 2 if randf() < 0.5 else 0
			var b_wins := (1 if randf() < 0.4 else 0) if a_wins == 2 else 2
			var winner := team_a if a_wins > b_wins else team_b
			_record_tournament_result(tournament_round, tournament_pair_index, team_a, team_b, winner, a_wins, b_wins)
			tournament_round_winners.append(winner)
			tournament_log.append("شبیه‌سازی: %s به سود %s" % [team_b if winner == team_a else team_a, winner])
			tournament_pair_index += 1
			continue
		tournament_current_teams = [team_a, team_b] if a_human else [team_b, team_a]
		tournament_opponent = tournament_current_teams[1]
		vs_ai = not (a_human and b_human)
		tournament_wins = [0, 0]
		tournament_match = 1
		tournament_log.append("دور %s: %s در برابر %s" % [_fa(tournament_round), tournament_current_teams[0], tournament_current_teams[1]])
		_refresh_tournament_bracket()
		_save_tournament_progress(true)
		state = GameState.TRANSITION
		status_label.text = "دور %s · %s در برابر %s" % [_fa(tournament_round), tournament_current_teams[0], tournament_current_teams[1]]
		_show_banner("مسابقهٔ دو بازیکن انسانی" if a_human and b_human else "نوبت بازیکن انسانی", Color(1.0, 0.82, 0.38))
		_delayed_tournament_match(1.2)
		return

func _update_move_count_label() -> void:
	if move_count_label != null:
		move_count_label.text = "حرکت در هر نوبت: %s  ·  سقف حرفه‌ای: %s" % [
			_fa(configured_moves), _fa(_professional_move_cap())]
	if score_target_label != null:
		score_target_label.text = "هدف قهرمانی: %s گل" % _fa(winning_score)
	if moves_down_button != null:
		moves_down_button.disabled = configured_moves <= _minimum_configured_moves()
	if moves_up_button != null:
		moves_up_button.disabled = configured_moves >= MAX_MOVES_PER_TURN
	if score_down_button != null:
		score_down_button.disabled = winning_score <= MIN_WINNING_SCORE
	if score_up_button != null:
		score_up_button.disabled = winning_score >= MAX_WINNING_SCORE
	if surface_cycle_button != null:
		_refresh_tournament_menu()

func _change_configured_moves(amount: int) -> void:
	configured_moves = clampi(configured_moves + amount,
		_minimum_configured_moves(), MAX_MOVES_PER_TURN)
	_update_move_count_label()

func _toggle_haptics() -> void:
	haptics_enabled = not haptics_enabled
	_refresh_tournament_menu()
	_save_winning_score()

func _toggle_reduced_motion() -> void:
	reduced_motion = not reduced_motion
	_refresh_tournament_menu()
	_save_winning_score()

func _toggle_colorblind_palette() -> void:
	colorblind_palette = not colorblind_palette
	_refresh_tournament_menu()
	_save_winning_score()
	if state != GameState.MENU and state != GameState.MATCH_OVER:
		_start_turn(current_player)


func _on_sfx_volume_changed(value: float) -> void:
	sfx_volume = clampf(value, 0.0, 1.0)
	sfx_volume_label.text = "صدای افکت‌ها · %s٪" % _fa(roundi(sfx_volume * 100.0))
	_save_winning_score()

func _apply_visual_theme() -> void:
	if table_surface == null or selected_surface != 3:
		return
	var palettes := [Color("#764d2b"), Color("#164b63"), Color("#20533b"), Color("#302650")]
	table_surface.color = palettes[clampi(theme_index, 0, palettes.size() - 1)]

func _current_date_key() -> String:
	var date := Time.get_date_dict_from_system()
	return "%04d-%02d-%02d" % [date.year, date.month, date.day]

func _start_daily_challenge() -> void:
	practice_mode = false
	daily_saved_settings = {
		"winning_score": winning_score,
		"configured_moves": configured_moves,
		"surface": selected_surface,
		"ai_difficulty": ai_difficulty,
		"vs_ai": vs_ai
	}
	daily_challenge = true
	daily_challenge_date = _current_date_key()
	daily_seed = absi(daily_challenge_date.hash())
	seed(daily_seed)
	tournament_mode = false
	professional_mode = false
	vs_ai = true
	ai_difficulty = DAILY_AI_DIFFICULTY
	winning_score = DAILY_WINNING_SCORE
	selected_surface = DAILY_SURFACE_INDEX
	_update_surface_visuals()
	_refresh_futsal_markings()
	for ball in balls:
		ball.linear_damp = SURFACE_DAMPING[selected_surface]
	_launch_configured_game()

func _restore_daily_settings() -> void:
	if daily_saved_settings.is_empty():
		return
	winning_score = int(daily_saved_settings.get("winning_score", DEFAULT_WINNING_SCORE))
	configured_moves = int(daily_saved_settings.get("configured_moves", DEFAULT_MOVES_PER_TURN))
	selected_surface = int(daily_saved_settings.get("surface", DAILY_SURFACE_INDEX))
	ai_difficulty = int(daily_saved_settings.get("ai_difficulty", DAILY_AI_DIFFICULTY))
	vs_ai = bool(daily_saved_settings.get("vs_ai", false))
	daily_saved_settings.clear()
	_update_surface_visuals()
	_refresh_futsal_markings()
	for ball in balls:
		ball.linear_damp = SURFACE_DAMPING[selected_surface]
	_update_move_count_label()

func _on_practice_pressed() -> void:
	daily_challenge = false
	tournament_mode = false
	professional_mode = false
	practice_mode = true
	practice_completed = false
	practice_step = 0
	practice_pass_done = false
	practice_gate_done = false
	vs_ai = false
	_launch_configured_game()

func _on_quick_game_pressed() -> void:
	practice_mode = false
	daily_challenge = false
	tournament_mode = false
	professional_mode = false
	winning_score = DEFAULT_WINNING_SCORE
	configured_moves = DEFAULT_MOVES_PER_TURN
	selected_surface = 3
	vs_ai = false
	_update_surface_visuals()
	_refresh_futsal_markings()
	for ball in balls:
		ball.linear_damp = SURFACE_DAMPING[selected_surface]
	_save_winning_score()
	_launch_configured_game()

func _cup_round_title(round_number: int) -> String:
	var total := _tournament_total_rounds()
	if tournament_size == 48:
		match round_number:
			1:
				return "مرحلهٔ مقدماتی · ۳۲ تیم و ۱۶ بازی"
			2:
				return "یک‌شانزدهم نهایی"
			3:
				return "یک‌هشتم نهایی"
			4:
				return "یک‌چهارم نهایی"
			5:
				return "نیمه‌نهایی"
			6:
				return "فینال"
	if round_number == total:
		return "فینال"
	if round_number == total - 1:
		return "نیمه‌نهایی"
	if round_number == total - 2:
		return "یک‌چهارم نهایی"
	return "دور %s" % _fa(round_number)

func _tournament_result_for(round_number: int, match_index: int) -> Dictionary:
	for result in tournament_results:
		if int(result.get("round", 0)) == round_number and int(result.get("match", -1)) == match_index:
			return result
	return {}

func _tournament_loser_wins(result: Dictionary) -> int:
	return int(result.get("b_wins", 0)) if str(result.get("winner", "")) == str(result.get("a", "")) else int(result.get("a_wins", 0))

func _tournament_final_standings() -> String:
	var rounds := _tournament_total_rounds()
	var final_result := _tournament_result_for(rounds, 0)
	if final_result.is_empty():
		return ""
	var semifinal_results: Array[Dictionary] = []
	for result in tournament_results:
		if int(result.get("round", 0)) == rounds - 1:
			semifinal_results.append(result)
	if semifinal_results.size() >= 2 and _tournament_loser_wins(semifinal_results[1]) > _tournament_loser_wins(semifinal_results[0]):
		semifinal_results.reverse()
	var third := str(semifinal_results[0].get("loser", "—")) if not semifinal_results.is_empty() else "—"
	var fourth := str(semifinal_results[1].get("loser", "—")) if semifinal_results.size() > 1 else "—"
	return "🥇 قهرمان: %s
🥈 نایب‌قهرمان: %s
🥉 سوم: %s
۴ـم: %s" % [
		final_result.get("winner", tournament_champion), final_result.get("loser", "—"), third, fourth]

func _refresh_tournament_bracket() -> void:
	if bracket_label == null:
		return
	var rows: Array[String] = ["جام %s تیمی · براکت %s دوری" % [_fa(tournament_size), _fa(_tournament_total_rounds())]]
	if tournament_entrants.is_empty():
		rows.append("پس از انتخاب تیم‌ها، پیش‌نمایش براکت نمایش داده می‌شود.")
		bracket_label.text = "\n".join(PackedStringArray(rows))
		return
	var teams := tournament_entrants.duplicate()
	for round_number in range(1, _tournament_total_rounds() + 1):
		rows.append("\n%s" % _cup_round_title(round_number))
		var next_teams: Array[String] = []
		var is_world_cup_preliminary := tournament_size == 48 and round_number == 1
		var game_team_count := 32 if is_world_cup_preliminary else teams.size()
		if is_world_cup_preliminary:
			for index in range(32, 48):
				var bye_team := str(teams[index])
				rows.append("✓ %s با استراحت مستقیم به دور ۳۲ تیمی صعود کرد" % bye_team)
				next_teams.append(bye_team)
		for index in range(0, game_team_count, 2):
			var match_index := int(index / 2)
			var team_a := str(teams[index])
			var team_b := str(teams[index + 1])
			var result := _tournament_result_for(round_number, match_index)
			if not result.is_empty():
				rows.append("✓ %s صعود کرد  ·  ✕ %s حذف شد  ·  %s–%s" % [
					result.get("winner", ""), result.get("loser", ""),
					_fa(int(result.get("a_wins", 0))), _fa(int(result.get("b_wins", 0)))])
				next_teams.append(str(result.get("winner", "")))
			else:
				var current_match := round_number == tournament_round and match_index == tournament_pair_index
				rows.append(("▶ بعدی: %s  ×  %s" if current_match else "%s  ×  %s") % [team_a, team_b])
				next_teams.append("برندهٔ مسابقه %s" % _fa(match_index + 1))
		teams = next_teams
	if tournament_champion != "":
		rows.append("\nرده‌بندی نهایی\n" + _tournament_final_standings())
	bracket_label.text = "\n".join(PackedStringArray(rows))

func _refresh_menu_gamification() -> void:
	if rank_label == null:
		return
	var xp := int(stats["matches"]) + int(stats["wins"]) * 2 + int(stats["goals"]) * 3 \
		+ int(stats["pro_goals"]) * 2 + int(stats["cups"]) * 8 + int(stats["daily_wins"]) * 5
	var level: int = 1 + int(xp / 20)
	var rank_names := ["تازه‌کار", "بازیکن میز", "ستارهٔ آرکید", "قهرمان کاغذی", "افسانهٔ سه‌توپ"]
	var rank_name: String = rank_names[mini(int((level - 1) / 3), rank_names.size() - 1)]
	rank_label.text = "سطح %s · %s" % [_fa(level), rank_name]
	rank_progress.value = xp % 20
	if int(stats["goals"]) < 1:
		quest_label.text = "مأموریت · اولین گل را ثبت کن"
	elif int(stats["goals"]) < 5:
		quest_label.text = "مأموریت · %s گل تا پوستهٔ اقیانوس" % _fa(5 - int(stats["goals"]))
	elif int(stats["wins"]) < 5:
		quest_label.text = "مأموریت · %s پیروزی تا نشان قهرمان" % _fa(5 - int(stats["wins"]))
	else:
		quest_label.text = "مأموریت روزانه · برای جایزهٔ امروز بجنگ!"

func _refresh_progress_ui() -> void:
	if progress_label == null:
		return
	_refresh_menu_gamification()
	progress_label.text = "📊 کارنامهٔ بازیکن\n🎮 بازی‌ها: %s   🏅 بردها: %s\n⚽ گل‌ها: %s   ↗ پاس‌ها: %s\n🎯 گل حرفه‌ای: %s\n🏆 جام‌ها: %s   ☀️ چالش روز: %s" % [
		_fa(int(stats["matches"])), _fa(int(stats["wins"])), _fa(int(stats["goals"])), _fa(int(stats["passes"])),
		_fa(int(stats["pro_goals"])), _fa(int(stats["cups"])), _fa(int(stats["daily_wins"]))
	]
	var catalog := [
		{"key":"first_goal","title":"اولین گل","metric":"goals","goal":1,"reward":"نشان گل‌زن"},
		{"key":"goals_10","title":"ده گل","metric":"goals","goal":10,"reward":"قاب گل‌زن"},
		{"key":"theme_ocean","title":"پوستهٔ اقیانوس","metric":"goals","goal":5,"reward":"پوستهٔ میز اقیانوس"},
		{"key":"theme_emerald","title":"پوستهٔ زمرد","metric":"goals","goal":15,"reward":"پوستهٔ میز زمرد"},
		{"key":"theme_neon","title":"پوستهٔ شب نئون","metric":"goals","goal":30,"reward":"پوستهٔ میز شب نئون"},
		{"key":"goals_25","title":"بیست‌وپنج گل","metric":"goals","goal":25,"reward":"نشان شعله"},
		{"key":"goals_50","title":"پنجاه گل","metric":"goals","goal":50,"reward":"نشان ستاره"},
		{"key":"goals_100","title":"صد گل","metric":"goals","goal":100,"reward":"عنوان صدگله"},
		{"key":"goals_200","title":"دویست گل","metric":"goals","goal":200,"reward":"عنوان گل‌زن نامدار"},
		{"key":"goals_500","title":"گل‌باران","metric":"goals","goal":500,"reward":"عنوان باران گل"},
		{"key":"matches_1","title":"اولین مسابقه","metric":"matches","goal":1,"reward":"عنوان تازه‌وارد"},
		{"key":"matches_10","title":"ده مسابقه","metric":"matches","goal":10,"reward":"نشان مسابقه‌جو"},
		{"key":"matches_25","title":"بیست‌وپنج مسابقه","metric":"matches","goal":25,"reward":"عنوان یار همیشگی"},
		{"key":"matches_50","title":"پنجاه مسابقه","metric":"matches","goal":50,"reward":"نشان اسطوره"},
		{"key":"matches_100","title":"صد مسابقه","metric":"matches","goal":100,"reward":"عنوان افسانه"},
		{"key":"first_win","title":"اولین پیروزی","metric":"wins","goal":1,"reward":"نشان پیروز"},
		{"key":"wins_3","title":"سریع‌العمل","metric":"wins","goal":3,"reward":"نشان برق‌آسا"},
		{"key":"wins_5","title":"پنج پیروزی","metric":"wins","goal":5,"reward":"نشان قهرمان"},
		{"key":"wins_10","title":"ده پیروزی","metric":"wins","goal":10,"reward":"عنوان فرمانروای میز"},
		{"key":"wins_25","title":"بیست‌وپنج پیروزی","metric":"wins","goal":25,"reward":"نشان طلایی"},
		{"key":"wins_50","title":"پنجاه پیروزی","metric":"wins","goal":50,"reward":"عنوان شکست‌ناپذیر"},
		{"key":"wins_100","title":"صد پیروزی","metric":"wins","goal":100,"reward":"عنوان قهرمان بزرگ"},
		{"key":"pro_goal","title":"گل حرفه‌ای","metric":"pro_goals","goal":1,"reward":"نشان حرفه‌ای"},
		{"key":"pro_5","title":"پنج گل حرفه‌ای","metric":"pro_goals","goal":5,"reward":"عنوان تاکتیک‌دان"},
		{"key":"pro_10","title":"ده گل حرفه‌ای","metric":"pro_goals","goal":10,"reward":"نشان ستارهٔ حرفه‌ای"},
		{"key":"pro_25","title":"بیست‌وپنج گل حرفه‌ای","metric":"pro_goals","goal":25,"reward":"عنوان استاد حرفه‌ای"},
		{"key":"pro_50","title":"پنجاه گل حرفه‌ای","metric":"pro_goals","goal":50,"reward":"نشان الماس"},
		{"key":"pro_100","title":"صد گل حرفه‌ای","metric":"pro_goals","goal":100,"reward":"عنوان گل‌زن افسانه‌ای"},
		{"key":"passes_1","title":"پاس اول","metric":"passes","goal":1,"reward":"نشان بازی‌ساز"},
		{"key":"passes_10","title":"ده پاس","metric":"passes","goal":10,"reward":"عنوان پاسور"},
		{"key":"passes_50","title":"پنجاه پاس","metric":"passes","goal":50,"reward":"نشان جادوگر پاس"},
		{"key":"passes_100","title":"صد پاس","metric":"passes","goal":100,"reward":"عنوان استاد پاس"},
		{"key":"passes_250","title":"دویست‌وپنجاه پاس","metric":"passes","goal":250,"reward":"نشان ارکستر پاس"},
		{"key":"daily_win","title":"چالش روزانه","metric":"daily_wins","goal":1,"reward":"نشان خورشید"},
		{"key":"daily_7","title":"هفت چالش","metric":"daily_wins","goal":7,"reward":"عنوان پیگیر"},
		{"key":"daily_30","title":"سی چالش","metric":"daily_wins","goal":30,"reward":"نشان قهرمان روزانه"},
		{"key":"daily_100","title":"صد چالش","metric":"daily_wins","goal":100,"reward":"نشان خورشید زرین"},
		{"key":"first_cup","title":"قهرمان جام","metric":"cups","goal":1,"reward":"نشان جام"},
		{"key":"cups_3","title":"سه جام","metric":"cups","goal":3,"reward":"عنوان سه‌گانه"},
		{"key":"cups_5","title":"پنج جام","metric":"cups","goal":5,"reward":"نشان پادشاه جام‌ها"},
		{"key":"cups_10","title":"ده جام","metric":"cups","goal":10,"reward":"عنوان اسطورهٔ جام‌ها"},
		{"key":"cups_20","title":"کلکسیونر جام","metric":"cups","goal":20,"reward":"عنوان کلکسیونر جام"},
		{"key":"matches_5","title":"پنج مسابقه","metric":"matches","goal":5,"reward":"نشان حضور پیوسته"}
	]
	var newly_unlocked := false
	var unlocked_count := 0
	var earned: Array[String] = []
	for item in catalog:
		if int(stats.get(item.metric, 0)) >= int(item.goal) and not unlocked_achievements.has(item.key):
			unlocked_achievements.append(item.key)
			newly_unlocked = true
			_show_toast("پاداش باز شد: %s · %s" % [item.title, item.reward])
		if unlocked_achievements.has(item.key):
			unlocked_count += 1
			earned.append("%s · 🎁 %s" % [item.title, item.reward])
	if newly_unlocked:
		_save_winning_score()
	var earned_preview := earned.slice(maxi(0, earned.size() - 4), earned.size())
	var theme_names := ["چوب کلاسیک", "اقیانوس (۵ گل)", "زمرد (۱۵ گل)", "شب نئون (۳۰ گل)"]
	var unlocked_themes: Array[String] = [theme_names[0]]
	if int(stats["goals"]) >= 5: unlocked_themes.append(theme_names[1])
	if int(stats["goals"]) >= 15: unlocked_themes.append(theme_names[2])
	if int(stats["goals"]) >= 30: unlocked_themes.append(theme_names[3])
	achievement_label.text = "دستاوردها و پاداش‌ها · %s/%s\n%s\nپوسته‌های بازشده: %s" % [
		_fa(unlocked_count), _fa(catalog.size()), " · ".join(PackedStringArray(earned_preview)) if not earned.is_empty() else "اولین گل را بزن!",
		"، ".join(PackedStringArray(unlocked_themes))]
	theme_index = 3 if int(stats["goals"]) >= 30 else (2 if int(stats["goals"]) >= 15 else (1 if int(stats["goals"]) >= 5 else 0))
	_apply_visual_theme()
	var already_done := settings_daily_won_date == _current_date_key()
	daily_challenge_button.text = "چالش امروز · ثبت شده ✓" if already_done else "☀️ چالش روزانه · بازی ثابت امروز"
	sfx_volume_slider.value = sfx_volume
	sfx_volume_label.text = "صدای افکت‌ها · %s٪" % _fa(roundi(sfx_volume * 100.0))
	haptics_button.text = "بازخورد لرزشی: %s" % ("روشن" if haptics_enabled else "خاموش")
	reduced_motion_button.text = "کاهش حرکت: %s" % ("روشن" if reduced_motion else "خاموش")
	colorblind_button.text = "سازگار با کوررنگی: %s" % ("روشن" if colorblind_palette else "خاموش")

func _unlock_achievement(key: String) -> void:
	if unlocked_achievements.has(key):
		return
	unlocked_achievements.append(key)
	_save_winning_score()
	_refresh_progress_ui()
	var labels := {
		"first_goal": "اولین گل · جایزه: نشان گل‌زن",
		"first_win": "اولین پیروزی · جایزه: نشان پیروز",
		"pro_goal": "گل حرفه‌ای · جایزه: نشان حرفه‌ای",
		"first_cup": "قهرمان جام · جایزه: نشان جام",
		"daily_win": "چالش روزانه · جایزه: نشان خورشید"
	}
	_show_toast("دستاورد تازه: %s" % labels.get(key, key))

func _record_match_result(winner: int) -> void:
	if match_recorded:
		return
	match_recorded = true
	stats["matches"] = int(stats["matches"]) + 1
	if winner == 1:
		stats["wins"] = int(stats["wins"]) + 1
		_unlock_achievement("first_win")
	if daily_challenge and winner == 1 and settings_daily_won_date != daily_challenge_date:
		settings_daily_won_date = daily_challenge_date
		stats["daily_wins"] = int(stats["daily_wins"]) + 1
		_unlock_achievement("daily_win")
	_save_winning_score()
	_refresh_progress_ui()

func _change_winning_score(amount: int) -> void:
	winning_score = clampi(winning_score + amount, MIN_WINNING_SCORE, MAX_WINNING_SCORE)
	_save_winning_score()
	_update_move_count_label()

func _show_main_menu() -> void:
	goal_pending = false
	if daily_challenge:
		_restore_daily_settings()
	daily_challenge = false
	practice_mode = false
	practice_completed = false
	get_tree().paused = false
	if pause_overlay != null:
		pause_overlay.visible = false
	state = GameState.MENU
	tournament_mode = false
	if victory_overlay != null:
		victory_overlay.visible = false
	professional_mode = false
	goal_meter_bg.visible = true
	goal_meter.visible = true
	is_dragging = false
	active_ball = null
	drag_ball = null
	for ball in balls:
		ball.linear_velocity = Vector2.ZERO
		ball.angular_velocity = 0.0
		ball.sleeping = true
		ball.visible = false
	menu_overlay.visible = true
	_set_menu_tab(0)
	_refresh_menu_gamification()
	_refresh_tournament_menu()
	aim_line.visible = false
	aim_tip.visible = false
	target_gate_line.visible = false
	_set_gate(false, true)
	start_game_button.text = "شروع بازی" if scores == [0, 0] else "شروع دوباره"
	_layout_hud(get_viewport().get_visible_rect().size, false)

func _on_menu_pressed() -> void:
	_pause_game()

func _on_start_game_pressed() -> void:
	practice_mode = false
	daily_challenge = false
	tournament_mode = false
	professional_mode = false
	_launch_configured_game()

func _on_professional_mode_pressed() -> void:
	practice_mode = false
	daily_challenge = false
	tournament_mode = false
	professional_mode = true
	configured_moves = clampi(configured_moves, MIN_MOVES_PER_TURN, _professional_move_cap())
	_update_move_count_label()
	_launch_configured_game()

func _launch_configured_game() -> void:
	if professional_mode:
		configured_moves = clampi(configured_moves, MIN_MOVES_PER_TURN, _professional_move_cap())
	moves_per_turn = DAILY_MOVES_PER_TURN if daily_challenge else MAX_MOVES_PER_TURN if practice_mode else mini(MAX_MOVES_PER_TURN, configured_moves + _surface_move_bonus())
	goal_meter_bg.visible = false
	goal_meter.visible = false
	if professional_mode:
		aim_line.visible = false
		aim_tip.visible = false
		target_gate_line.visible = false
		goal_meter.size.x = 0.0
	menu_overlay.visible = false
	tutorial_overlay.visible = false
	if professional_mode and not _tutorial_has_been_seen():
		tutorial_step = 0
		_refresh_tutorial_step()
		tutorial_overlay.visible = true
		return
	_start_game_now()

func _tutorial_has_been_seen() -> bool:
	var settings := ConfigFile.new()
	if settings.load(USER_SETTINGS_PATH) != OK:
		return false
	return settings.get_value("progress", "tutorial_seen", false) == true

func _refresh_tutorial_step() -> void:
	var pages := [
		["فلیک و قدرت", "در حالت حرفه‌ای توپ را در جهت شوت فلیک کنید. اگر دستگاه فشار لمس را پشتیبانی کند، همان فشار قدرت را تعیین می‌کند؛ وگرنه سرعت فلیک مهم است.", "فلیک  ➜  توپ  ─────▶  مسیر"],
		["پاس از شکاف", "هر شوت باید از فاصلهٔ میان دو توپ دیگر عبور کند. خطای برخورد یا ردنشدن از شکاف، نوبت را می‌سوزاند.", "توپ  ─────▶  ○  شکاف  ○"],
		["بازکردن دروازه", "بعد از پاس، توپ را از خط هجوم عبور دهید تا مسیر دروازه باز شود. وقتی راه باز شد، هدف را به سمت دروازه بگیرید.", "پاس ✓  ·  عبور از خط  ·  مسیر آزاد"],
		["قانون زمین شما", "سقف این زمین %s حرکت در هر نوبت است. گل پیش از حرکت %s پذیرفته نمی‌شود. حالا آمادهٔ تمرین هستید!" % [
			_fa(moves_per_turn), _fa(mini(3, moves_per_turn))], "سقف حرفه‌ای: %s حرکت" % _fa(_professional_move_cap())]
	]
	var page: Array = pages[clampi(tutorial_step, 0, pages.size() - 1)]
	tutorial_title.text = "آموزش حرفه‌ای · %s/%s" % [_fa(tutorial_step + 1), _fa(pages.size())]
	tutorial_text.text = page[1]
	tutorial_guide_demo.text = page[2]
	tutorial_continue_button.text = "شروع تمرین" if tutorial_step == pages.size() - 1 else "مرحلهٔ بعد ←"

func _on_tutorial_continue_pressed() -> void:
	if tutorial_step < 3:
		tutorial_step += 1
		_refresh_tutorial_step()
		return
	var settings := ConfigFile.new()
	settings.load(USER_SETTINGS_PATH)
	settings.set_value("progress", "tutorial_seen", true)
	settings.save(USER_SETTINGS_PATH)
	tutorial_overlay.visible = false
	professional_mode = false
	goal_meter_bg.visible = true
	goal_meter.visible = true
	aim_line.visible = true
	aim_tip.visible = true
	target_gate_line.visible = true
	practice_mode = true
	practice_completed = false
	practice_step = 0
	practice_pass_done = false
	practice_gate_done = false
	moves_per_turn = MAX_MOVES_PER_TURN
	_start_game_now()

func _start_game_now() -> void:
	for ball in balls:
		ball.visible = true
	_start_new_match()

func _show_victory_screen() -> void:
	if practice_completed:
		victory_title.text = "تمرین کامل شد!"
		victory_summary.text = "سه مهارت را تمرین کردی: پاس دقیق، بازکردن دروازه و شوت نهایی."
		victory_overlay.visible = true
		return
	var champion_name := tournament_champion if tournament_mode and tournament_champion != "" \
		else _player_display_name(current_player)
	victory_title.text = ("قهرمان جام: %s" if tournament_mode else "قهرمان: %s") % champion_name
	if tournament_mode:
		victory_summary.text = _tournament_final_standings() + "\\n\\nجام حذفی %s تیمی · %s بازیکن انسانی" % [
			_fa(tournament_size), _fa(tournament_human_players)
		]
	else:
		victory_summary.text = "نتیجهٔ نهایی  %s  —  %s گل" % [
			_fa(scores[current_player - 1]), _fa(winning_score)
		]
	victory_overlay.visible = true
	_spawn_paper_confetti()

func _on_victory_replay_pressed() -> void:
	victory_overlay.visible = false
	if practice_completed:
		_on_practice_pressed()
		return
	if tournament_mode:
		_on_tournament_start_pressed()
	else:
		_start_new_match()

func _spawn_paper_confetti() -> void:
	var winner_color := _team_color_for_name(tournament_champion) if tournament_mode \
		and tournament_champion != "" else _player_team_color(current_player)
	var runner_color := _player_team_color(2 if current_player == 1 else 1)
	var palette := [winner_color, winner_color.lightened(0.32), runner_color,
		runner_color.lightened(0.28), Color(1.0, 0.86, 0.52)]
	var view_size := get_viewport().get_visible_rect().size
	for i in range(0 if reduced_motion else 110):
		var piece := ColorRect.new()
		piece.color = palette[i % palette.size()]
		piece.size = Vector2(randf_range(7.0, 15.0), randf_range(4.0, 9.0))
		piece.position = Vector2(randf_range(0.0, view_size.x), randf_range(-120.0, 150.0))
		piece.rotation = randf_range(-PI, PI)
		piece.mouse_filter = Control.MOUSE_FILTER_IGNORE
		hud_root.add_child(piece)
		var duration := randf_range(1.8, 3.0)
		var target := piece.position + Vector2(randf_range(-240.0, 240.0), randf_range(480.0, 1100.0))
		var tw := create_tween().set_parallel(true)
		tw.tween_property(piece, "position", target, duration).set_trans(Tween.TRANS_SINE)
		tw.tween_property(piece, "rotation", piece.rotation + randf_range(-12.0, 12.0), duration)
		tw.tween_property(piece, "modulate:a", 0.0, duration * 0.5).set_delay(duration * 0.5)
		get_tree().create_timer(duration).timeout.connect(piece.queue_free)

func _show_banner(text: String, color: Color = Color(1, 0.95, 0.3)) -> void:
	banner_label.text = text
	banner_label.modulate = color
	banner_label.scale = Vector2.ONE if reduced_motion else Vector2(0.72, 0.72)
	banner_label.pivot_offset = banner_label.size * 0.5
	if reduced_motion:
		banner_label.modulate.a = 1.0
		return
	var tw := create_tween()
	tw.tween_property(banner_label, "scale", Vector2(1.04, 1.04), 0.18) \
		.set_trans(Tween.TRANS_BACK).set_ease(Tween.EASE_OUT)
	tw.tween_interval(0.80)
	tw.tween_property(banner_label, "modulate:a", 0.0, 0.32)

func _show_toast(text: String) -> void:
	toast_label.text = text
	toast_label.modulate = Color(1, 1, 1, 0.8)
	var tw := create_tween()
	tw.tween_interval(6.0)
	tw.tween_property(toast_label, "modulate:a", 0.0, 0.8)

func _spawn_balls() -> void:
	for i in range(3):
		var ball := RigidBody2D.new()
		ball.name = "Ball%d" % i
		ball.gravity_scale = 0.0
		ball.linear_damp = SURFACE_DAMPING[selected_surface]
		ball.angular_damp = 4.2
		ball.contact_monitor = true
		ball.max_contacts_reported = 4
		# شوت‌های پرسرعت توپ را از میان توپ دیگر رد نکنند
		ball.continuous_cd = RigidBody2D.CCD_MODE_CAST_RAY

		var mat := PhysicsMaterial.new()
		mat.bounce = 0.30
		mat.friction = 0.10
		ball.physics_material_override = mat

		var col := CollisionShape2D.new()
		var circle := CircleShape2D.new()
		circle.radius = BALL_RADIUS
		col.shape = circle
		ball.add_child(col)

		var visual_root := Node2D.new()
		visual_root.name = "PaperVisual"
		ball.add_child(visual_root)

		var pts := PackedVector2Array()
		var blend := randf_range(-2.6, 2.6)
		for v in range(12):
			var ang := float(v) * TAU / 12.0
			var r := BALL_RADIUS * randf_range(0.86, 1.04)
			r *= 1.0 + 0.10 * cos(ang * 2.0 + blend)
			pts.append(Vector2(cos(ang) * r, sin(ang) * r))

		var shadow := Polygon2D.new()
		shadow.polygon = pts
		shadow.color = Color(0, 0, 0, 0.30)
		shadow.position = Vector2(6, 8)
		visual_root.add_child(shadow)

		var body := Polygon2D.new()
		body.polygon = pts
		body.color = Color(0.97, 0.96, 0.91)
		visual_root.add_child(body)

		var outline := Line2D.new()
		outline.width = 2.0
		outline.default_color = Color(0.78, 0.74, 0.64, 0.55)
		var loop := PackedVector2Array(pts)
		loop.append(pts[0])
		outline.points = loop
		visual_root.add_child(outline)

		var crease := Line2D.new()
		crease.width = 2.5
		crease.default_color = Color(0.36, 0.55, 0.85, 0.42)
		crease.points = PackedVector2Array([
			pts[1] * 0.62, Vector2.ZERO, pts[5] * 0.68, pts[8] * 0.58
		])
		visual_root.add_child(crease)
		ball_crease_lines.append(crease)
		var crest := Polygon2D.new()
		crest.polygon = PackedVector2Array([
			Vector2(-12, -12), Vector2(12, -12), Vector2(14, -3), Vector2(10, 7),
			Vector2.ZERO + Vector2(0, 13), Vector2(-10, 7), Vector2(-14, -3)
		])
		crest.color = Color(0.16, 0.48, 0.72, 0.96)
		visual_root.add_child(crest)
		ball_team_crests.append(crest)
		var accent := Polygon2D.new()
		accent.polygon = PackedVector2Array([Vector2(-8, -9), Vector2(-3, -9), Vector2(-3, 5), Vector2(-8, 2)])
		accent.color = Color.WHITE
		visual_root.add_child(accent)
		ball_crest_accents.append(accent)
		var crest_logo := Sprite2D.new()
		crest_logo.name = "ClubCrestLogo"
		crest_logo.scale = Vector2(0.18, 0.18)
		crest_logo.visible = false
		visual_root.add_child(crest_logo)
		ball_team_logo_sprites.append(crest_logo)
		var team_mark := Label.new()
		team_mark.text = "۱"
		team_mark.position = Vector2(-13, -16)
		team_mark.size = Vector2(26, 32)
		team_mark.horizontal_alignment = HORIZONTAL_ALIGNMENT_CENTER
		team_mark.vertical_alignment = VERTICAL_ALIGNMENT_CENTER
		team_mark.add_theme_font_size_override("font_size", 17)
		team_mark.add_theme_color_override("font_color", Color.WHITE)
		team_mark.add_theme_color_override("font_outline_color", Color(0, 0, 0, 0.7))
		team_mark.add_theme_constant_override("outline_size", 2)
		team_mark.mouse_filter = Control.MOUSE_FILTER_IGNORE
		visual_root.add_child(team_mark)
		ball_team_marks.append(team_mark)
		ball_visuals.append(visual_root)

		ball.body_entered.connect(_on_ball_body_entered.bind(ball))
		add_child(ball)
		balls.append(ball)


func _start_new_match() -> void:
	goal_pending = false
	match_recorded = false
	_play_kickoff_whistle()
	if daily_challenge:
		seed(daily_seed)
	if tournament_mode and tournament_resume_pending:
		scores = tournament_resume_scores.duplicate()
		tournament_resume_pending = false
	else:
		scores = [0, 0]
	current_player = 1
	_start_turn(2 if tournament_mode and tournament_match % 2 == 0 else 1)
	_show_toast("")

func _start_turn(player_idx: int) -> void:
	goal_pending = false
	current_player = player_idx
	for i in range(ball_crease_lines.size()):
		var team_name := _player_display_name(current_player)
		var logo_path := _team_logo_asset_path(team_name) if tournament_mode else ""
		var crest_texture: Texture2D
		if not logo_path.is_empty():
			crest_texture = load(logo_path) as Texture2D
		var show_team_logo := crest_texture != null
		var show_national_emoji := tournament_mode and tournament_kind == 0 and not show_team_logo
		ball_team_logo_sprites[i].texture = crest_texture
		ball_team_logo_sprites[i].visible = show_team_logo
		ball_team_crests[i].visible = not (show_team_logo or show_national_emoji)
		ball_crest_accents[i].visible = not (show_team_logo or show_national_emoji)
		ball_team_marks[i].visible = not show_team_logo
		ball_crease_lines[i].default_color = _player_team_color(current_player).lightened(0.10)
		ball_team_crests[i].color = _player_team_color(current_player)
		ball_crest_accents[i].color = _team_secondary_color(team_name)
		ball_team_marks[i].text = _player_mark_text(current_player)
		ball_team_marks[i].add_theme_color_override("font_color", _team_mark_color(current_player))
	_refresh_goal_net()
	moves_left = moves_per_turn
	state = GameState.TURN_SETUP
	active_ball = null
	other_balls.clear()
	shot_collided = false
	gap_crossed = false
	pass_line_valid = false
	drag_ball = null
	is_dragging = false
	aim_line.visible = false
	aim_tip.visible = false
	target_gate_line.visible = false
	_set_gate(practice_mode and practice_step >= 2, true)

	var base := [
		Vector2(360, 1520), Vector2(540, 1390), Vector2(720, 1520)
	]
	var practice_layouts := [
		[Vector2(540, 1200), Vector2(400, 1450), Vector2(680, 1450)],
		[Vector2(540, 1350), Vector2(400, 1140), Vector2(680, 1140)],
		[Vector2(540, 1500), Vector2(400, 1250), Vector2(680, 1250)]
	]
	for i in range(3):
		var b := balls[i]
		var p: Vector2 = practice_layouts[practice_step][i] if practice_mode else base[i] + Vector2(randf_range(-58, 58), randf_range(-46, 46))
		b.sleeping = false
		b.linear_velocity = Vector2.ZERO if practice_mode else Vector2.from_angle(randf_range(0.0, TAU)) * randf_range(150.0, 245.0)
		b.angular_velocity = 0.0 if practice_mode else randf_range(-6.0, 6.0)
		b.global_position = p
		PhysicsServer2D.body_set_state(
			b.get_rid(),
			PhysicsServer2D.BODY_STATE_TRANSFORM,
			Transform2D(randf_range(0.0, TAU), p)
		)
		var visual := ball_visuals[i]
		if reduced_motion or practice_mode:
			visual.position = Vector2.ZERO
			visual.scale = Vector2.ONE
		else:
			visual.position = Vector2(0, -56)
			visual.scale = Vector2(0.82, 0.58)
			var drop_tween := create_tween().set_parallel(true)
			drop_tween.tween_property(visual, "position", Vector2.ZERO, 0.38) \
				.set_trans(Tween.TRANS_BOUNCE).set_ease(Tween.EASE_OUT)
			drop_tween.tween_property(visual, "scale", Vector2.ONE, 0.38) \
				.set_trans(Tween.TRANS_BACK).set_ease(Tween.EASE_OUT)

	status_label.text = "توپ‌ها روی میز پخش می‌شوند"
	_show_banner("نوبت %s" % _player_display_name(current_player),
		Color(0.45, 0.80, 1.0) if current_player == 1 else Color(1.0, 0.52, 0.52))
	_update_hud()
	if current_player == 2 and vs_ai:
		call_deferred("_queue_ai_turn")

func _segment_distance_to_point(start: Vector2, finish: Vector2, point: Vector2) -> float:
	var segment := finish - start
	var length_squared := segment.length_squared()
	if length_squared <= 0.001:
		return start.distance_to(point)
	var projection := clampf((point - start).dot(segment) / length_squared, 0.0, 1.0)
	return point.distance_to(start + segment * projection)

func _queue_ai_turn() -> void:
	if ai_turn_pending or current_player != 2 or not vs_ai:
		return
	ai_turn_pending = true
	while state == GameState.TURN_SETUP:
		await get_tree().create_timer(0.08).timeout
		if current_player != 2 or not vs_ai:
			ai_turn_pending = false
			return
	if state != GameState.WAITING_FOR_INPUT or current_player != 2:
		ai_turn_pending = false
		return
	await get_tree().create_timer(0.45 if ai_difficulty == 1 else 0.72).timeout
	if state != GameState.WAITING_FOR_INPUT or current_player != 2:
		ai_turn_pending = false
		return
	var best_ball: RigidBody2D = null
	var best_aim := Vector2.UP
	var best_cost := INF
	var best_distance := 0.0
	var best_clearance := -INF
	var fallback_ball: RigidBody2D = null
	var fallback_aim := Vector2.UP
	var fallback_distance := 0.0
	var fallback_clearance := -INF
	var goal_target := Vector2(GOAL_RECT.get_center().x, GOAL_RECT.end.y + BALL_RADIUS * 1.5)
	var objective := goal_target if gate_open else Vector2(goal_target.x, _attack_line_y() - BALL_RADIUS)
	var safety := BALL_RADIUS * 2.0 + 6.0
	for candidate in balls:
		var blockers: Array[RigidBody2D] = []
		for other in balls:
			if other != candidate:
				blockers.append(other)
		if blockers.size() != 2:
			continue
		var point_a := blockers[0].global_position
		var point_b := blockers[1].global_position
		var gap_length := point_a.distance_to(point_b)
		if gap_length < safety * 1.8:
			continue
		var min_fraction := safety / gap_length
		for sample_fraction in [0.5, 0.28, 0.72]:
			var fraction := lerpf(min_fraction, 1.0 - min_fraction, float(sample_fraction))
			var crossing := point_a.lerp(point_b, fraction)
			var clearance_a := _segment_distance_to_point(candidate.global_position, crossing, point_a)
			var clearance_b := _segment_distance_to_point(candidate.global_position, crossing, point_b)
			var clearance := minf(clearance_a, clearance_b)
			var direction := (crossing - candidate.global_position).normalized()
			if direction.length_squared() < 0.001:
				continue
			var distance := candidate.global_position.distance_to(crossing)
			if clearance > fallback_clearance and clearance >= BALL_RADIUS * 2.0 - 8.0:
				fallback_ball = candidate
				fallback_aim = direction
				fallback_distance = distance
				fallback_clearance = clearance
			if clearance < BALL_RADIUS * 2.0 + 2.0:
				continue
			var to_objective := (objective - candidate.global_position).normalized()
			var alignment := direction.dot(to_objective)
			var cost := distance * 0.12 + (1.0 - alignment) * 340.0 \
				+ absf(crossing.x - goal_target.x) * 0.035 - clearance * 0.025
			if cost < best_cost:
				best_cost = cost
				best_ball = candidate
				best_aim = direction
				best_distance = distance
				best_clearance = clearance
	if best_ball == null:
		best_ball = fallback_ball
		best_aim = fallback_aim
		best_distance = fallback_distance
		best_clearance = fallback_clearance
	if best_ball == null or best_clearance < BALL_RADIUS * 2.0 - 8.0:
		ai_turn_pending = false
		await get_tree().create_timer(0.45).timeout
		if state == GameState.WAITING_FOR_INPUT and current_player == 2:
			_start_turn(2)
		return
	var base_power: float = [2050.0, 2500.0, 2900.0][clampi(ai_difficulty - 1, 0, 2)]
	var power := clampf(maxf(base_power, best_distance * 2.75), 1450.0, 3200.0)
	active_ball = best_ball
	ai_turn_pending = false
	_shoot_ball(best_ball, best_aim * power)

func _switch_turn() -> void:
	_start_turn(2 if current_player == 1 else 1)

func _notification(what: int) -> void:
	if what == NOTIFICATION_WM_GO_BACK_REQUEST:
		_handle_back_request()
	elif what == NOTIFICATION_APPLICATION_FOCUS_OUT and state != GameState.MENU \
			and state != GameState.MATCH_OVER and state != GameState.PAUSED:
		_pause_game()

func _handle_back_request() -> void:
	if exit_confirmation != null and exit_confirmation.visible:
		return
	if tutorial_overlay != null and tutorial_overlay.visible:
		tutorial_overlay.visible = false
		menu_overlay.visible = true
		state = GameState.MENU
	elif state == GameState.PAUSED:
		_resume_game()
	elif state == GameState.MATCH_OVER:
		_show_main_menu()
	elif state != GameState.MENU:
		_pause_game()
	elif exit_confirmation != null:
		exit_confirmation.popup_centered()

func _pause_game() -> void:
	if state == GameState.MENU or state == GameState.MATCH_OVER or state == GameState.PAUSED:
		return
	cup_intermission = false
	pause_title.text = "بازی متوقف شد"
	pause_resume_button.text = "ادامهٔ بازی"
	if tournament_mode:
		_save_tournament_progress(true)
	state_before_pause = state
	state = GameState.PAUSED
	pause_overlay.visible = true
	bracket_label.visible = tournament_mode
	if tournament_mode:
		_refresh_tournament_bracket()
	get_tree().paused = true

func _resume_game() -> void:
	get_tree().paused = false
	pause_overlay.visible = false
	if cup_intermission:
		var action := cup_intermission_action
		cup_intermission = false
		cup_intermission_action = ""
		pause_resume_button.text = "ادامهٔ بازی"
		if action == "resume":
			_launch_configured_game()
		else:
			_advance_tournament_bracket()
		return
	state = state_before_pause

func _leave_match_for_menu() -> void:
	get_tree().paused = false
	pause_overlay.visible = false
	_show_main_menu()

func _on_exit_confirmed() -> void:
	get_tree().quit()

func _input(event: InputEvent) -> void:
	if event is InputEventKey and event.is_action_pressed("ui_cancel"):
		_handle_back_request()
		get_viewport().set_input_as_handled()
		return
	# تا وقتی سیستم لمسی را به ماوس تبدیل نکرده، کلیک ماوس هم پذیرفته می‌شود
	var pointing := event is InputEventScreenTouch or event is InputEventMouseButton \
		or event is InputEventScreenDrag or event is InputEventMouseMotion
	if not pointing:
		return

	if event is InputEventMouseButton and event.button_index != MOUSE_BUTTON_LEFT:
		return
	if event is InputEventMouseButton and not event.pressed and not is_dragging:
		return

	# مختصات رویداد در فضای خود نود (با احتساب دوربین/لرزش/مقیاس پنجره)
	var local_event := make_input_local(event)
	var pos: Vector2 = local_event.position

	if event is InputEventScreenTouch or event is InputEventMouseButton:
		if event.pressed:
			_begin_drag(pos, event)
		elif is_dragging:
			_end_drag(pos, event)
	elif (event is InputEventScreenDrag or event is InputEventMouseMotion) and is_dragging:
		_update_drag(pos, event)

func _begin_drag(pos: Vector2, event: InputEvent) -> void:
	if state != GameState.WAITING_FOR_INPUT:
		return
	var best: RigidBody2D = null
	var best_d := BALL_RADIUS * 1.8
	for b in balls:
		var d: float = b.global_position.distance_to(pos)
		if d <= best_d:
			best_d = d
			best = b
	drag_ball = best
	active_ball = best
	is_dragging = best != null
	if is_dragging:
		drag_current_pos = pos
		drag_start_pos = pos
		pro_touch_pressure_min = 1.0
		pro_touch_pressure_max = 0.0
		pro_touch_pressure_samples = 0
		pro_peak_flick_speed = 0.0
		pro_last_sample_pos = pos
		pro_last_sample_time_usec = Time.get_ticks_usec()
		_sample_professional_input(pos, event)
		if not professional_mode:
			_update_target_gate_preview(best)
		_play_sfx(720.0, 760.0, 0.05, -22.0)

func _update_drag(pos: Vector2, event: InputEvent) -> void:
	_sample_professional_input(pos, event)
	drag_current_pos = pos
	if professional_mode:
		aim_line.visible = false
		aim_tip.visible = false
		target_gate_line.visible = false
		goal_meter.size.x = 0.0
		return
	var pull := (drag_ball.global_position - pos).limit_length(MAX_DRAG_DIST)
	var ratio := pull.length() / MAX_DRAG_DIST
	_update_target_gate_preview(drag_ball)
	if pull.length() < 8.0:
		aim_line.visible = false
		aim_tip.visible = false
		return
	var color := Color(0.25, 1.0, 0.45, 0.92).lerp(Color(1.0, 0.28, 0.22, 0.95), ratio)
	aim_line.visible = true
	aim_line.default_color = color
	aim_tip.visible = true
	aim_tip.color = color
	aim_line.points = PackedVector2Array([
		drag_ball.global_position,
		drag_ball.global_position + pull
	])
	aim_tip.position = drag_ball.global_position + pull
	aim_tip.rotation = pull.angle()

func _sample_professional_input(pos: Vector2, event: InputEvent) -> void:
	var now_usec := Time.get_ticks_usec()
	var elapsed := maxf(float(now_usec - pro_last_sample_time_usec) / 1000000.0, 0.004)
	pro_peak_flick_speed = maxf(pro_peak_flick_speed,
		pos.distance_to(pro_last_sample_pos) / elapsed)
	var pressure := 0.0
	if event is InputEventScreenTouch:
		pressure = event.pressure
	elif event is InputEventScreenDrag:
		pressure = event.pressure
	if pressure > 0.01:
		pro_touch_pressure_min = minf(pro_touch_pressure_min, pressure)
		pro_touch_pressure_max = maxf(pro_touch_pressure_max, pressure)
		pro_touch_pressure_samples += 1
	pro_last_sample_pos = pos
	pro_last_sample_time_usec = now_usec

func _professional_shot_power(has_pressure: bool, pressure: float, peak_speed: float, stroke_length: float = 0.0) -> float:
	# Measure finger flick speed in design pixels/second. A small dead zone avoids
	# weak accidental drags; the eased curve still distinguishes gentle, medium,
	# and fast flicks before reaching the full-power ceiling.
	var speed_intensity := clampf((peak_speed - 60.0) / 650.0, 0.0, 1.0)
	var stroke_intensity := clampf((stroke_length - 30.0) / 310.0, 0.0, 1.0)
	var intensity := pow(speed_intensity, 0.72) * 0.75 + stroke_intensity * 0.25
	if has_pressure:
		var pressure_intensity := clampf((pressure - 0.04) / 0.96, 0.0, 1.0)
		intensity = maxf(intensity, pressure_intensity * 0.88)
	return lerpf(220.0, MAX_DRAG_DIST * IMPULSE_MULTIPLIER, intensity)

func _professional_shot_impulse(swipe: Vector2, has_pressure: bool = false,
		pressure: float = 0.0, peak_speed: float = 0.0) -> Vector2:
	if swipe.length_squared() < 0.001:
		return Vector2.ZERO
	return swipe.normalized() * _professional_shot_power(has_pressure, pressure, peak_speed, swipe.length())

func _end_drag(pos: Vector2, event: InputEvent) -> void:
	_sample_professional_input(pos, event)
	is_dragging = false
	aim_line.visible = false
	aim_tip.visible = false
	target_gate_line.visible = false
	if drag_ball == null:
		return
	if professional_mode:
		var swipe := pos - drag_start_pos
		if swipe.length() > MIN_SHOT_DRAG_DIST:
			var pressure_range := pro_touch_pressure_max - pro_touch_pressure_min
			var pressure_supported := pro_touch_pressure_samples >= 2 \
				and (pressure_range >= 0.04 or pro_touch_pressure_max < 0.43 \
				or pro_touch_pressure_max > 0.57)
			_shoot_ball(drag_ball, _professional_shot_impulse(swipe,
				pressure_supported, pro_touch_pressure_max, pro_peak_flick_speed))
		else:
			active_ball = null
	else:
		var pull := drag_ball.global_position - pos
		if pull.length() > MIN_SHOT_DRAG_DIST:
			_shoot_ball(drag_ball, pull.limit_length(MAX_DRAG_DIST) * IMPULSE_MULTIPLIER)
		else:
			active_ball = null
	drag_ball = null

func _current_turn_move_number() -> int:
	return moves_per_turn - moves_left + 1

func _update_target_gate_preview(selected: RigidBody2D) -> void:
	if professional_mode:
		target_gate_line.visible = false
		return
	var others: Array[Vector2] = []
	for b in balls:
		if b != selected:
			others.append(b.global_position)
	if others.size() == 2:
		target_gate_line.visible = true
		target_gate_line.points = PackedVector2Array([others[0], others[1]])

func _shoot_ball(ball: RigidBody2D, impulse: Vector2) -> void:
	state = GameState.BALLS_MOVING
	prev_active_pos = ball.global_position
	shot_origin = ball.global_position
	gap_crossed = false
	shot_collided = false
	shot_physics_frames = 0

	other_balls.clear()
	for b in balls:
		if b != ball:
			other_balls.append(b)
	pass_line_valid = other_balls.size() == 2
	if pass_line_valid:
		pass_line_a = other_balls[0].global_position
		pass_line_b = other_balls[1].global_position

	ball.sleeping = false
	ball.apply_central_impulse(impulse)
	ball.apply_torque_impulse(randf_range(-1400.0, 1400.0))
	_vibrate_haptics(0.035)
	_play_sfx(280.0, 150.0, 0.08)
	status_label.text = ""
	_update_hud()

func _process(delta: float) -> void:
	if main_camera == null:
		return
	var show_drag_meter := is_dragging and (state == GameState.WAITING_FOR_INPUT)
	goal_meter_bg.visible = show_drag_meter
	goal_meter.visible = show_drag_meter
	if not show_drag_meter:
		goal_meter.size.x = 0.0
	elif professional_mode:
		var swipe := drag_current_pos - drag_start_pos
		var pressure_range := pro_touch_pressure_max - pro_touch_pressure_min
		var pressure_supported := pro_touch_pressure_samples >= 2 and (pressure_range >= 0.04 \
			or pro_touch_pressure_max < 0.43 or pro_touch_pressure_max > 0.57)
		var power := _professional_shot_power(pressure_supported, pro_touch_pressure_max,
			pro_peak_flick_speed, swipe.length())
		goal_meter.size.x = goal_meter_bg.size.x * clampf((power - 220.0) / (MAX_DRAG_DIST * IMPULSE_MULTIPLIER - 220.0), 0.0, 1.0)
		goal_meter.color = Color("#63d5e8")
	if shake_strength > 0.15:
		shake_strength = lerpf(shake_strength, 0.0, 10.0 * delta)
		main_camera.position = camera_center + Vector2(
			randf_range(-shake_strength, shake_strength),
			randf_range(-shake_strength, shake_strength)
		)
	else:
		shake_strength = 0.0
		main_camera.position = camera_center
	# نوار سنجش نزدیکی به خط هجوم
	if goal_meter != null and active_ball != null and is_dragging and not professional_mode:
		var target := _attack_line_y()
		var span := maxf(absf(shot_origin.y - target), 1.0)
		var ratio := clampf(1.0 - absf(active_ball.global_position.y - target) / span, 0.0, 1.0)
		goal_meter.size.x = goal_meter_bg.size.x * ratio

func _trigger_shake(amount: float) -> void:
	if reduced_motion:
		return
	shake_strength = maxf(shake_strength, amount)

func _vibrate_haptics(duration: float = 0.05) -> void:
	if haptics_enabled and OS.has_feature("mobile"):
		Input.vibrate_handheld(roundi(duration * 1000.0))

func _physics_process(_delta: float) -> void:
	if state == GameState.TURN_SETUP:
		var setup_stopped := true
		for b in balls:
			if b.linear_velocity.length() > STOP_SPEED_THRESHOLD:
				setup_stopped = false
				break
		if setup_stopped:
			for b in balls:
				b.linear_velocity = Vector2.ZERO
				b.angular_velocity = 0.0
			for b in balls:
				b.sleeping = true
			state = GameState.WAITING_FOR_INPUT
			status_label.text = ""
			_update_hud()
		return
	if state != GameState.BALLS_MOVING or active_ball == null or goal_pending:
		return

	# apply_central_impulse is integrated after this frame's script callbacks.
	# Ignore the pre-integration zero velocities so every shot is not judged
	# as a stationary foul before the physics server applies its impulse.
	shot_physics_frames += 1
	if shot_physics_frames == 1:
		prev_active_pos = active_ball.global_position
		return

	if shot_collided:
		var collision_stopped := true
		for b in balls:
			if b.linear_velocity.length() > STOP_SPEED_THRESHOLD:
				collision_stopped = false
				break
		if collision_stopped:
			_finish_shot(ShotKind.FOUL, "برخورد با توپ دیگر! نوبت سوخت.")
		return

	var cur := active_ball.global_position

	# عبور از شکاف را پیش از داوری گل/خروج ثبت می‌کنیم.
	if not gap_crossed and pass_line_valid:
		if Geometry2D.segment_intersects_segment(
				prev_active_pos, cur, pass_line_a, pass_line_b) != null:
			gap_crossed = true
			_play_sfx(540.0, 780.0, 0.09)

	# گل هم فقط با پاس معتبر و عبور کامل توپ از خط دروازه ثبت می‌شود.
	if cur.y + BALL_RADIUS <= GOAL_RECT.end.y + 6.0 \
		and cur.x >= GOAL_RECT.position.x + BALL_RADIUS \
		and cur.x <= GOAL_RECT.end.x - BALL_RADIUS \
		and _is_gate_open_for(cur):
		if not gap_crossed:
			_finish_shot(ShotKind.FOUL, "توپ باید از شکاف بین دو توپ عبور کند؛ نوبت سوخت.")
		elif professional_mode and _current_turn_move_number() < mini(3, moves_per_turn):
			_finish_shot(ShotKind.FOUL, _professional_early_goal_message())
		else:
			_begin_goal_celebration()
		return
	# ۲) افتادن توپ از زمین (میز + دهانهٔ دروازه) → خطا
	for b in balls:
		if not _is_on_field(b.global_position):
			_finish_shot(ShotKind.FOUL, "خطا! توپ از روی میز بیرون افتاد.")
			return

	prev_active_pos = cur

	# ۳) توقف کامل → داوری
	var all_stopped := true
	for b in balls:
		if b.linear_velocity.length() > STOP_SPEED_THRESHOLD:
			all_stopped = false
			break
	if all_stopped:
		_judge_shot()

func _begin_goal_celebration() -> void:
	if goal_pending:
		return
	goal_pending = true
	status_label.text = "توپ را تا تور دنبال کن…"
	_show_banner("گللل!", Color(0.3, 1.0, 0.5))
	goal_particles.restart()
	_trigger_shake(14.0)
	_play_goal_celebration()
	_vibrate_haptics(0.12)
	await get_tree().create_timer(1.25, false).timeout
	if state != GameState.BALLS_MOVING or not goal_pending:
		return
	goal_pending = false
	_finish_shot(ShotKind.GOAL)

func _is_on_field(p: Vector2) -> bool:
	var goal_tunnel := Rect2(
		GOAL_RECT.position - Vector2(BALL_RADIUS, BALL_RADIUS),
		GOAL_RECT.size + Vector2(BALL_RADIUS * 2.0, BALL_RADIUS)
	)
	return TABLE_RECT.has_point(p) or goal_tunnel.has_point(p)

func _on_ball_body_entered(body: Node, source_ball: RigidBody2D) -> void:
	if body.name == "GoalBackstop":
		_animate_soft_net()
	if state != GameState.BALLS_MOVING or source_ball != active_ball:
		return
	if body is RigidBody2D and balls.has(body) and not shot_collided:
		shot_collided = true
		_trigger_shake(7.0)
		_play_sfx(160.0, 95.0, 0.13)

## ترتیب داوری اصلاح‌شده: ابتدا دستاوردها (گل / عبور از شکاف / باز کردن دروازه)
## ثبت می‌شوند و تنها اگر هیچ‌کدام رخ نداده باشد خطا اعلام می‌شود.
func _judge_shot() -> void:
	if shot_collided:
		_finish_shot(ShotKind.FOUL, "برخورد با توپ دیگر! نوبت سوخت.")
		return
	if not gap_crossed:
		_finish_shot(ShotKind.FOUL, "توپ باید از شکاف بین دو توپ عبور کند؛ نوبت سوخت.")
		return
	var opened := false
	for b in balls:
		if b.global_position.y < _attack_line_y():
			opened = true
			break
	if opened:
		_set_gate(true)
	_finish_shot(ShotKind.PASS)

func _professional_early_goal_message() -> String:
	var required_move := mini(3, moves_per_turn)
	var messages := [
		"عجله نکن، مرد! گل از حرکت %s حساب می‌شود؛ نوبت سوخت." % _fa(required_move),
		"یواش قهرمان! هنوز حرکت %s نرسیده؛ گل قبول نیست!" % _fa(required_move),
		"چه عجله‌ای! اول %s حرکت، بعد جشن گل؛ نوبت سوخت." % _fa(required_move)
	]
	return messages.pick_random()

func _match_target_score() -> int:
	return 1 if daily_challenge else winning_score

func _finish_shot(kind: ShotKind, foul_reason: String = "") -> void:
	match kind:
		ShotKind.GOAL:
			if practice_mode:
				if practice_step < 2:
					_after_mistake("این مرحله هنوز کامل نشده؛ هدف تمرین را دنبال کن.")
					return
				practice_completed = true
				practice_mode = false
				state = GameState.MATCH_OVER
				_show_banner("تمرین کامل شد!", Color(0.35, 1.0, 0.64))
				_show_victory_screen()
				return
			scores[current_player - 1] += 1
			stats["goals"] = int(stats["goals"]) + 1
			_unlock_achievement("first_goal")
			if professional_mode:
				stats["pro_goals"] = int(stats["pro_goals"]) + 1
				_unlock_achievement("pro_goal")
			if not daily_challenge:
				_save_winning_score()
			_refresh_progress_ui()
			_update_hud()
			if scores[current_player - 1] >= _match_target_score() and tournament_mode:
				_finish_tournament_match()
			elif scores[current_player - 1] >= _match_target_score():
				_play_crowd_cheer()
				var human_lost := current_player != 1 or not vs_ai
				if human_lost:
					_play_defeat_sting()
				_record_match_result(current_player)
				state = GameState.MATCH_OVER
				status_label.text = "%s برنده شد!" % _player_display_name(current_player)
				_show_banner("قهرمان: %s" % _player_display_name(current_player), Color(0.3, 1.0, 0.5))
				_show_victory_screen()
			else:
				state = GameState.TRANSITION
				status_label.text = ""
				_delayed_turn(1.8)
			return

		ShotKind.FOUL:
			_vibrate_haptics(0.08)
			_trigger_shake(8.0)
			_play_sfx(220.0, 110.0, 0.20)
			_after_mistake(foul_reason if foul_reason != "" else "خطا!")
			return

		_:
			pass

	# هر پاس موفق یک حرکت از سهمیه کم می‌کند.
	if kind == ShotKind.PASS:
		stats["passes"] = int(stats["passes"]) + 1
		_refresh_progress_ui()
		_save_winning_score()
		_play_sfx(540.0, 780.0, 0.10)
		if practice_mode:
			if practice_step < 2:
				practice_step += 1
				practice_pass_done = practice_step >= 1
				practice_gate_done = practice_step >= 2
				_setup_practice_drill()
			else:
				moves_left = moves_per_turn
				state = GameState.WAITING_FOR_INPUT
				_update_hud()
			return
	moves_left -= 1
	if moves_left <= 0:
		state = GameState.TRANSITION
		status_label.text = "حرکت‌های مجاز تمام شد؛ نوبت حریف."
		_show_banner("پایان نوبت", Color(1.0, 0.82, 0.38))
		_update_hud()
		_delayed_turn(1.2)
	else:
		state = GameState.WAITING_FOR_INPUT
		status_label.text = ""
		_update_hud()

func _finish_tournament_match() -> void:
	tournament_wins[current_player - 1] += 1
	_update_hud()
	if tournament_wins[current_player - 1] < 2:
		state = GameState.TRANSITION
		status_label.text = "%s این بازی را برد؛ یک برد تا صعود!" % _player_display_name(current_player)
		_show_banner("یک برد تا صعود!", Color(1.0, 0.82, 0.38))
		_save_tournament_progress(true)
		_delayed_tournament_match(2.0)
		return
	var winner_name: String = tournament_current_teams[current_player - 1]
	var loser_name: String = tournament_current_teams[1 if current_player == 1 else 0]
	_play_crowd_cheer()
	if tournament_human_teams.has(loser_name):
		_play_defeat_sting()
	tournament_log.append("نتیجهٔ سری: %s %s–%s %s" % [
		winner_name, _fa(tournament_wins[current_player - 1]),
		_fa(tournament_wins[1 if current_player == 1 else 0]), loser_name
	])
	_record_tournament_result(tournament_round, tournament_pair_index,
		tournament_current_teams[0], tournament_current_teams[1], winner_name,
		tournament_wins[0], tournament_wins[1])
	tournament_round_winners.append(winner_name)
	tournament_pair_index += 1
	tournament_awaiting_round_advance = tournament_pair_index >= int(tournament_remaining.size() / 2)
	tournament_wins = [0, 0]
	tournament_match = 0
	_refresh_tournament_bracket()
	_save_tournament_progress(true)
	_show_cup_intermission("advance")

func _delayed_tournament_match(delay_sec: float) -> void:
	await get_tree().create_timer(delay_sec).timeout
	if state == GameState.TRANSITION and tournament_mode:
		tournament_match += 1
		tournament_resume_scores = [0, 0]
		scores = [0, 0]
		_save_tournament_progress(true)
		_start_new_match()

func _setup_practice_drill() -> void:
	var layouts := [
		[Vector2(540, 1200), Vector2(400, 1450), Vector2(680, 1450)],
		[Vector2(540, 1350), Vector2(400, 1140), Vector2(680, 1140)],
		[Vector2(540, 1500), Vector2(400, 1250), Vector2(680, 1250)]
	]
	for i in range(balls.size()):
		var ball := balls[i]
		ball.global_position = layouts[practice_step][i]
		ball.linear_velocity = Vector2.ZERO
		ball.angular_velocity = 0.0
		ball.sleeping = true
		PhysicsServer2D.body_set_state(ball.get_rid(), PhysicsServer2D.BODY_STATE_TRANSFORM, ball.global_transform)
	active_ball = null
	current_player = 1
	moves_left = moves_per_turn
	practice_pass_done = practice_step >= 1
	practice_gate_done = practice_step >= 2
	_set_gate(practice_step >= 2, true)
	state = GameState.WAITING_FOR_INPUT
	_update_hud()
	_show_banner("تمرین %s/۳" % _fa(practice_step + 1), Color(0.48, 0.88, 1.0))

func _after_mistake(reason: String) -> void:
	if practice_mode:
		_setup_practice_drill()
		status_label.text = "دوباره امتحان کن · %s" % reason
		return
	state = GameState.TRANSITION
	status_label.text = reason
	if reason.begins_with("عجله") or reason.begins_with("یواش") \
			or reason.begins_with("چه عجله‌ای"):
		_show_banner("عجله نکن، مرد!", Color(1.0, 0.75, 0.26))
	else:
		_show_banner("نوبت سوخت", Color(1.0, 0.38, 0.38))
	_update_hud()
	_delayed_turn(1.5)

func _delayed_turn(delay_sec: float) -> void:
	await get_tree().create_timer(delay_sec).timeout
	if state == GameState.TRANSITION:
		_switch_turn()

func _update_hud() -> void:
	var mark1 := "▶ " if current_player == 1 else "   "
	var mark2 := "▶ " if current_player == 2 else "   "
	var emblem1 := "◈ %s · " % _player_mark_text(1) if tournament_mode else ""
	var emblem2 := "◈ %s · " % _player_mark_text(2) if tournament_mode else ""
	p1_score_label.text = "%s%s%s" % [mark1, emblem1, _player_display_name(1)]
	p2_score_label.text = "%s%s%s" % [mark2, emblem2, _player_display_name(2)]
	p1_score_value.text = "%s/%s" % [_fa(scores[0]), _fa(_match_target_score())]
	p2_score_value.text = "%s/%s" % [_fa(scores[1]), _fa(_match_target_score())]

	var gate_txt := "آزاد" if gate_open else "مسدود"
	if practice_mode:
		var practice_prompts := ["توپ میانی را از شکاف دو توپ پایین عبور بده.",
			"حالا از شکاف رد شو و توپ را بالاتر از خط هجوم متوقف کن.",
			"دروازه باز است؛ از شکاف عبور کن و به هدف شوت بزن."]
		status_label.text = "تمرین %s/۳ · %s" % [_fa(practice_step + 1), practice_prompts[practice_step]]
	var total_tournament_rounds := _tournament_total_rounds()
	var cup_score := " · جام %s/%s" % [_fa(tournament_round), _fa(total_tournament_rounds)] if tournament_mode else ""
	turn_info_label.text = "نوبت %s · حرکت %s/%s%s" % [
		_player_display_name(current_player), _fa(moves_left), _fa(moves_per_turn), cup_score
	]
	if not practice_mode and status_label.text.is_empty():
		status_label.text = "هدف %s · مسیر %s" % [_fa(_match_target_score()), gate_txt]
	if goal_meter != null:
		goal_meter.color = Color(0.3, 1.0, 0.5) if gate_open else Color(1.0, 0.35, 0.35)
		if not is_dragging:
			goal_meter.size.x = 0.0

## ارقام فارسی برای HUD
func _fa(n: int) -> String:
	var digits := ["۰", "۱", "۲", "۳", "۴", "۵", "۶", "۷", "۸", "۹"]
	var s := str(n)
	var out := ""
	for i in range(s.length()):
		var ch := s.substr(i, 1)
		var idx := ch.to_int()
		out += digits[idx] if ch.is_valid_int() else ch
	return out
