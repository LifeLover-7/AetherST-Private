extends SceneTree

func _initialize() -> void:
	call_deferred("_run")

func _run() -> void:
	var packed := load("res://main.tscn") as PackedScene
	if packed == null:
		push_error("Could not load the native game scene")
		quit(1)
		return

	var game := packed.instantiate()
	root.add_child(game)
	await process_frame
	await process_frame

	if game.menu_tab_buttons.size() != 4:
		push_error("The native main menu did not initialize all four tabs")
		quit(1)
		return
	if game.surface_cycle_button == null or game.start_game_button == null:
		push_error("The native game setup controls did not initialize")
		quit(1)
		return

	print("Native boot smoke test passed: main scene and menu initialized.")
	quit(0)
