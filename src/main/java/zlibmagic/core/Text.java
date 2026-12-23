package zlibmagic.core;

import java.util.Locale;

/** 화면과 로그의 언어. 시스템 언어가 한국어면 한국어, 그 밖에는 영어로 보인다. */
public final class Text {
    private static final boolean KOREAN = "ko".equals(Locale.getDefault(Locale.Category.DISPLAY).getLanguage());

    private Text() {
    }

    public static String t(String english, String korean) {
        return KOREAN ? korean : english;
    }
}
