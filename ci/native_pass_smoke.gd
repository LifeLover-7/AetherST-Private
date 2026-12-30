extends SceneTree

const WAITING_FOR_INPUT := 2
const BALLS_MOVING := 3

func _initialize() -> void:
	call_deferred("_run")

func _run() -> void:
	var packed := load("res://main.tscn") as PackedScene
	var game = packed.instantiate()
	root.add_child(game)
	await process_frame
	print("Smoke checkpoint: scene booted")
	var setup_failures: Array[String] = []
	if game.menu_tab_buttons.size() != 4:
		setup_failures.append("Pre-release settings and offline progress tabs are missing")
	if game.daily_challenge_button == null or game.quick_game_button == null \
			or game.practice_button == null:
		setup_failures.append("Daily challenge or quick play control is missing")
	if game.pause_overlay == null or game.theme_cycle_button == null:
		setup_failures.append("Pause overlay or unlockable visual theme control is missing")
	var bracket_test_log: Array[String] = ["Round 1 · Team A vs Team B"]
	game.tournament_log = bracket_test_log
	game._refresh_tournament_bracket()
	if not game.bracket_label.text.contains("Team A"):
		setup_failures.append("Visual tournament bracket did not render its round log")
	game.tournament_kind = 1
	var club_roster: Array = game._tournament_team_pool()
	if club_roster.size() != 48 or club_roster.has("الهلال") or not club_roster.has("النصر") or not club_roster.has("اینتر میامی"):
		setup_failures.append("Club roster must offer 48 distinct teams without adding excluded الهلال")
	if club_roster[0] != "استقلال":
		setup_failures.append("Esteghlal must be the first Iranian club available in the cup")
	game.tournament_kind = 0
	var national_roster: Array = game._tournament_team_pool()
	if national_roster.size() < 50 or national_roster.has("اسرائیل"):
		setup_failures.append("Expanded national roster or exclusion is incorrect")
	game.tournament_human_players = 1
	game._cycle_tournament_human_players()
	game._cycle_tournament_human_players()
	game._cycle_tournament_human_players()
	if game.tournament_human_players != 4 or game.tournament_size < 4:
		setup_failures.append("Cup setup must allow four human participants and enough bracket slots")
	game.tournament_human_players = 1
	game._refresh_tournament_menu()
	if game.tournament_team3_button == null or game.tournament_team4_button == null:
		setup_failures.append("Native cup roster must expose team slots for four human participants")
	if game._team_display_mark("ایران") != "🇮🇷":
		setup_failures.append("National-team badges should use the ready-made flag emoji")
	if not game._club_logo_asset_path("آرسنال").ends_with("arsenal.png"):
		setup_failures.append("Selected club crests should load the supplied Arsenal PNG")
	for iranian_club in ["پرسپولیس", "استقلال", "تراکتور", "سپاهان"]:
		if game._club_logo_asset_path(iranian_club).is_empty():
			setup_failures.append("Supplied Iranian club crests should be available for %s" % iranian_club)
	if not game._national_logo_asset_path("ایران").ends_with("iran.png"):
		setup_failures.append("Selected national teams should load the supplied Iran crest PNG")
	if not game._national_logo_asset_path("کامرون").ends_with("cameroon.png"):
		setup_failures.append("Provided Cameroon crest should be available in national-team selection")
	if game._team_color_for_name("پرسپولیس") != Color("#d62e3d"):
		setup_failures.append("Persepolis badge color must stay red")
	if game._team_secondary_color("بارسلونا") != Color("#153c75"):
		setup_failures.append("Barcelona crest must preserve its blue accent")
	game.tutorial_step = 0
	game._refresh_tutorial_step()
	if not game.tutorial_title.text.contains("۱/۴"):
		setup_failures.append("Interactive tutorial stepper did not initialize")
	var gentle_flick_power: float = game._professional_shot_power(false, 0.0, 450.0)
	var fast_flick_power: float = game._professional_shot_power(false, 0.0, 1450.0)
	if fast_flick_power <= gentle_flick_power or gentle_flick_power <= 220.0:
		setup_failures.append("Professional flick speed is not mapped to distinct shot power")
	if not setup_failures.is_empty():
		for failure_message in setup_failures:
			push_error(failure_message)
		quit(1)
		return

	game.professional_mode = false
	game.moves_per_turn = 3
	game.moves_left = 3
	game._start_new_match()
	for _frame in range(600):
		await physics_frame
		if game.state == WAITING_FOR_INPUT:
			break
	if game.state != WAITING_FOR_INPUT:
		push_error("Turn setup did not settle")
		quit(1)
		return

	print("Smoke checkpoint: turn setup settled")
	var positions := [Vector2(440, 1500), Vector2(540, 1350), Vector2(640, 1500)]
	for i in range(3):
		var ball: RigidBody2D = game.balls[i]
		ball.global_position = positions[i]
		PhysicsServer2D.body_set_state(
			ball.get_rid(), PhysicsServer2D.BODY_STATE_TRANSFORM, ball.global_transform)
		ball.linear_velocity = Vector2.ZERO
		ball.angular_velocity = 0.0
		ball.sleeping = true

	game.active_ball = game.balls[1]
	game._shoot_ball(game.active_ball, Vector2(0, 600))
	for _frame in range(600):
		await physics_frame
		if game.state != BALLS_MOVING:
			break

	if game.shot_collided or game.state != WAITING_FOR_INPUT or game.moves_left != 2:
		var failure := (
			"Pass gap test failed. State %s, moves %s, collided %s; "
			+ "status: %s, crossed: %s, ball: %s"
		) % [game.state, game.moves_left, game.shot_collided,
			game.status_label.text, game.gap_crossed, game.active_ball.global_position]
		push_error(failure)
		quit(1)
		return
	print("Smoke checkpoint: pass-gap shot completed")
	var failures: Array[String] = []
	game._pause_game()
	if game.state != 6 or not game.pause_overlay.visible or not paused:
		failures.append("Pause overlay did not freeze and expose the live game")
	if game.bracket_label.visible:
		failures.append("Normal-game pause incorrectly displays tournament bracket content")
	game._resume_game()
	if game.state != WAITING_FOR_INPUT or paused:
		failures.append("Resume did not restore the active turn")
	game.stats["goals"] = 5
	game.theme_index = 0
	game._cycle_visual_theme()
	if game.theme_index != 1:
		failures.append("Five-goal milestone did not unlock the ocean theme")
	game.stats["goals"] = 0
	game.theme_index = 0
	if game._minimum_configured_moves() != 2:
		failures.append("Normal-mode minimum move count is not two")
	game.professional_mode = true
	if game._minimum_configured_moves() != 2:
		failures.append("Professional-mode minimum move count is not two")
	game.professional_mode = false
	game.selected_surface = 4
	if game._professional_move_cap() != 2:
		failures.append("Low-friction professional move cap is not two")
	game.selected_surface = 1
	if game._professional_move_cap() != 3:
		failures.append("Futsal professional move cap is not three")
	game.selected_surface = 0
	if game._professional_move_cap() != 4:
		failures.append("High-friction professional move cap is not four")
	game.selected_surface = 3
	game.tournament_size = 4
	if game._tournament_total_rounds() != 2:
		failures.append("A four-team cup must have two knockout rounds")
	game.tournament_size = 48
	if game._tournament_total_rounds() != 6:
		failures.append("A 48-team cup must have six knockout rounds")
	game.tournament_size = 4
	for expected_size in range(8, 49, 4):
		game._cycle_tournament_size()
		if game.tournament_size != expected_size:
			failures.append("Tournament size should cycle in steps of four up to 48 entrants")
	game._cycle_tournament_size()
	if game.tournament_size != 4:
		failures.append("Tournament size should wrap from 48 back to four entrants")
	game.tournament_size = 49
	game._refresh_tournament_menu()
	if game.tournament_size != 48:
		failures.append("Tournament size must be capped at 48 entrants")
	game.tournament_size = 3
	game._refresh_tournament_menu()
	if game.tournament_size != 4:
		failures.append("Tournament size must be at least four entrants")
	game.tournament_size = 4
	var pro_short_swipe: Vector2 = game._professional_shot_impulse(
		Vector2(0, -40), false, 0.0, 0.0)
	var pro_long_swipe: Vector2 = game._professional_shot_impulse(
		Vector2(0, -500), false, 0.0, 0.0)
	var pro_light_pressure: Vector2 = game._professional_shot_impulse(
		Vector2(0, -80), true, 0.15, 0.0)
	var pro_heavy_pressure: Vector2 = game._professional_shot_impulse(
		Vector2(0, -80), true, 0.85, 0.0)
	if pro_long_swipe.length() <= pro_short_swipe.length():
		failures.append("Professional shot power does not respond to swipe intensity")
	if pro_heavy_pressure.length() <= pro_light_pressure.length():
		failures.append("Professional shot power does not respond to touch pressure")
	var pro_slow_flick: Vector2 = game._professional_shot_impulse(
		Vector2(0, -80), false, 0.0, 180.0)
	var pro_fast_flick: Vector2 = game._professional_shot_impulse(
		Vector2(0, -80), false, 0.0, 1200.0)
	if pro_fast_flick.length() <= pro_slow_flick.length():
		failures.append("Fallback professional power does not respond to flick speed")
	game.selected_surface = 5
	if game._surface_move_bonus() != 1:
		failures.append("High-friction surface did not grant its bonus move")
	game.selected_surface = 4
	if game._surface_move_bonus() != 0:
		failures.append("Low-friction surface incorrectly granted a bonus move")
	if game.get_node_or_null("GoalBackstop") == null:
		failures.append("Goal tunnel has no physical backstop")
	game.gap_crossed = false
	game.pass_line_valid = true
	game.pass_line_a = Vector2(440, 1100)
	game.pass_line_b = Vector2(640, 1100)
	game.shot_origin = Vector2(540, 1300)
	game.active_ball.global_position = Vector2(540, 900)
	game.balls[0].global_position = Vector2(400, 900)
	game._judge_shot()
	if game.state != 4 or game.gate_open:
		failures.append("A path-only false pass was accepted instead of fouled")
	game.winning_score = 2
	game.scores[0] = 1
	game._update_hud()
	if game.p1_score_value.text != "۱/۲":
		failures.append("Configurable score target is missing from the scoreboard")
	game._finish_shot(2)
	if game.state != 5:
		failures.append("Match did not end at the configured score target")
	game._handle_back_request()
	if game.state != 0 or not game.menu_overlay.visible or game.victory_overlay.visible:
		failures.append("Back request did not return cleanly to the game menu")
	var old_surface: int = game.selected_surface
	game._cycle_surface()
	if game.selected_surface == old_surface or game.surface_pattern_nodes.is_empty():
		failures.append("Surface selector did not update the rendered court")
	game.tournament_mode = true
	game.tournament_wins = [0, 0]
	game.tournament_team_indices = [0, 1]
	if game._player_display_name(1) != "ایران" or game._player_display_name(2) != "ژاپن":
		failures.append("Tournament team names are not applied to both players")
	game.current_player = 1
	game._finish_tournament_match()
	if game.tournament_wins[0] != 1 or game.state != 4:
		failures.append("First tournament match did not advance the series")
	game._finish_tournament_match()
	print("Smoke checkpoint: cup final processed")
	if game.state != 5 or not game.victory_overlay.visible:
		failures.append("Tournament champion did not receive the victory screen")
	game._show_main_menu()
	game.vs_ai = true
	game.ai_difficulty = 1
	game._start_turn(2)
	for _frame in range(900):
		await physics_frame
		if game.state == BALLS_MOVING:
			break
	if game.state != BALLS_MOVING or game.active_ball == null:
		failures.append("AI did not schedule and launch a shot")
	game.vs_ai = false
	game._show_main_menu()
	game._set_gate(true, true)
	var goal_probe: RigidBody2D = game.balls[0]
	goal_probe.global_position = Vector2(540, 180)
	PhysicsServer2D.body_set_state(
		goal_probe.get_rid(), PhysicsServer2D.BODY_STATE_TRANSFORM, goal_probe.global_transform)
	goal_probe.linear_velocity = Vector2(0, -600)
	goal_probe.sleeping = false
	for _frame in range(20):
		await physics_frame
	if goal_probe.linear_velocity.y <= 0 or goal_probe.linear_velocity.y >= 270.0:
		failures.append("Goal backstop bounce is missing or still too forceful")
	var manual_score: int = game.winning_score
	var manual_moves: int = game.configured_moves
	var manual_surface: int = game.selected_surface
	var manual_difficulty: int = game.ai_difficulty
	var manual_ai: bool = game.vs_ai
	game.winning_score = 6
	game.configured_moves = 7
	game.selected_surface = 5
	game.ai_difficulty = 1
	game.vs_ai = false
	game._start_daily_challenge()
	if game._match_target_score() != 1 or game.moves_per_turn != 3 \
			or game.selected_surface != 3 or game.ai_difficulty != 2 \
			or not game.vs_ai or game.configured_moves != 7:
		failures.append("Daily challenge rules were not fixed independently of manual settings")
	game._save_winning_score()
	var persisted_settings := ConfigFile.new()
	if persisted_settings.load("user://se_toop_settings.cfg") != OK \
			or int(persisted_settings.get_value("game", "winning_score", -1)) != 6 \
			or int(persisted_settings.get_value("game", "surface", -1)) != 5 \
			or int(persisted_settings.get_value("game", "ai_difficulty", -1)) != 1 \
			or bool(persisted_settings.get_value("game", "vs_ai", true)):
		failures.append("Saving daily progress overwrote the persisted manual game setup")
	game._show_main_menu()
	if game.winning_score != 6 or game.configured_moves != 7 \
			or game.selected_surface != 5 or game.ai_difficulty != 1 or game.vs_ai:
		failures.append("Daily challenge did not restore the player's manual setup")
	game.winning_score = manual_score
	game.configured_moves = manual_moves
	game.selected_surface = manual_surface
	game.ai_difficulty = manual_difficulty
	game.vs_ai = manual_ai
	game._save_winning_score()
	game._on_practice_pressed()
	if not game.practice_mode or game.moves_per_turn != 9 \
			or game.practice_step != 0 or game.balls[0].global_position != Vector2(540, 1200):
		failures.append("Practice did not launch its first fixed, guided drill")
	game._finish_shot(1)
	if game.practice_step != 1 or game.balls[0].global_position != Vector2(540, 1350):
		failures.append("Practice did not advance to its second guided drill after a pass")
	game._finish_shot(1)
	if game.practice_step != 2 or not game.gate_open:
		failures.append("Practice did not unlock the final open-goal drill")
	game._finish_shot(2)
	if not game.practice_completed or game.state != 5 or not game.victory_overlay.visible:
		failures.append("Practice completion did not show its own completion flow")
	game._on_victory_replay_pressed()
	if not game.practice_mode or game.practice_step != 0:
		failures.append("Completed practice could not be replayed from the victory screen")
	game._show_main_menu()
	game.selected_net_style = 1
	game._refresh_goal_net()
	for line in game.net_diagonal_lines:
		for point in line.points:
			if point.x < game.GOAL_RECT.position.x or point.x > game.GOAL_RECT.end.x \
					or point.y < game.GOAL_RECT.position.y or point.y > game.GOAL_RECT.end.y:
				failures.append("Metal net geometry extends outside the goal frame")
	game.selected_net_style = 3
	game._refresh_goal_net()
	if game.paper_crease_lines.is_empty() or not game.paper_crease_lines[0].visible \
			or game.net_vertical_lines[0].visible:
		failures.append("Paper net does not read as a creased sheet")
	game.selected_net_style = 4
	game._refresh_goal_net()
	if game.net_vertical_lines.is_empty() or not game.net_vertical_lines[0].visible:
		failures.append("Soft vibrating net style did not render its net strands")
	var rear_goal_y: float = game.GOAL_RECT.position.y - game.WALL_THICKNESS * 0.5
	var rear_line_inset: float = game.goal_line.width * 0.5
	if not is_equal_approx(game.goal_line.points[0].y, rear_goal_y) \
			or not is_equal_approx(game.goal_line.points[1].y, rear_goal_y) \
			or not is_equal_approx(game.goal_line.points[0].x, game.GOAL_RECT.position.x + rear_line_inset) \
			or not is_equal_approx(game.goal_line.points[1].x, game.GOAL_RECT.end.x - rear_line_inset):
		failures.append("Gate status line must be centered in the rear wall and end inside both posts")
	game._set_gate(true, true)
	if game.goal_line.default_color.g < 0.9:
		failures.append("Rear goal line did not light when the gate opened")
	game._set_gate(false, true)
	if not game.goal_backstop is AnimatableBody2D \
			or not is_equal_approx(game.goal_backstop.physics_material_override.bounce, 0.04):
		failures.append("Soft net backstop did not use a compliant low-rebound collision")
	game.reduced_motion = false
	game._animate_soft_net()
	if game.goal_backstop_shape.position.y >= 0.0 \
			or game.net_backstop_tween == null or not game.net_backstop_tween.is_running():
		failures.append("Soft net collision mesh did not yield and recoil when struck")
	if game.rank_label == null or game.rank_progress == null \
			or not game.rank_label.text.contains("سطح"):
		failures.append("Gamified menu level and XP display did not initialize")
	if not failures.is_empty():
		for failure_message in failures:
			push_error(failure_message)
		quit(1)
		return
	var goals_before_celebration := int(game.stats["goals"])
	game.scores[0] = 0
	game.scores[1] = 0
	game.winning_score = 15
	game.current_player = 1
	game.active_ball = game.balls[0]
	game.state = 3
	game.goal_pending = false
	game._begin_goal_celebration()
	await create_timer(0.1).timeout
	if not game.goal_pending or game.state != 3 or game.victory_overlay.visible:
		push_error("Goal result appeared before its celebration animation finished")
		quit(1)
		return
	await create_timer(1.3).timeout
	if game.goal_pending or int(game.stats["goals"]) != goals_before_celebration + 1:
		push_error("Goal score was not committed after its celebration delay")
		quit(1)
		return
	print("Native smoke tests passed: goal animation delay, rear goal line, soft net, pass, bounce, and score.")
	quit(0)
