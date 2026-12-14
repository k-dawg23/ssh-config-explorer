package ui

import (
	"image/color"

	"fyne.io/fyne/v2"
	"fyne.io/fyne/v2/theme"
)

type explorerTheme struct{}

func (explorerTheme) Font(style fyne.TextStyle) fyne.Resource {
	return theme.DefaultTheme().Font(style)
}

func (explorerTheme) Icon(name fyne.ThemeIconName) fyne.Resource {
	return theme.DefaultTheme().Icon(name)
}

func (explorerTheme) Size(name fyne.ThemeSizeName) float32 {
	if name == "appTitle" {
		return 22
	}
	return theme.DefaultTheme().Size(name)
}

func (explorerTheme) Color(name fyne.ThemeColorName, _ fyne.ThemeVariant) color.Color {
	switch name {
	case theme.ColorNameBackground:
		return color.NRGBA{24, 24, 24, 255}
	case theme.ColorNameForeground:
		return color.NRGBA{255, 255, 255, 255}
	case theme.ColorNameForegroundOnPrimary:
		return color.NRGBA{16, 27, 53, 255}
	case theme.ColorNameSelection:
		return color.NRGBA{32, 90, 120, 255}
	case theme.ColorNameFocus:
		return color.NRGBA{40, 111, 136, 255}
	case theme.ColorNameButton:
		return color.NRGBA{39, 41, 46, 255}
	case theme.ColorNamePrimary:
		return color.NRGBA{37, 150, 190, 255}
	case theme.ColorNameSeparator:
		return color.NRGBA{56, 61, 70, 255}
	case theme.ColorNameInputBackground:
		return color.NRGBA{34, 37, 43, 255}
	default:
		return theme.DefaultTheme().Color(name, theme.VariantDark)
	}
}

type primaryTheme struct{ explorerTheme }

func (t primaryTheme) Color(name fyne.ThemeColorName, variant fyne.ThemeVariant) color.Color {
	if name == theme.ColorNameHover || name == theme.ColorNameFocus {
		return color.NRGBA{50, 171, 213, 255}
	}
	return t.explorerTheme.Color(name, variant)
}
