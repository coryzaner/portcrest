package patch

func WuaResultOK(code int) bool {
	return code == 2 || code == 3
}
