# -*- coding: utf-8 -*-
"""Burp 없이 테스트하기 위한 burp 모듈 대역. 익스텐션이 상속하는 인터페이스 이름만 제공한다."""


class IBurpExtender(object):
    pass


class IHttpListener(object):
    pass


class IProxyListener(object):
    pass


class IMessageEditorTabFactory(object):
    pass


class IMessageEditorTab(object):
    pass
