"""Tests for the SSH honeypot server module."""

from __future__ import annotations

from honeypot.ssh_server import HoneypotSSHServer
from honeypot.virtual_fs import AdvancedShell, VirtualFileSystem


class TestAdvancedShell:
    def setup_method(self) -> None:
        self.shell = AdvancedShell(username="testuser")

    def test_whoami(self) -> None:
        assert "testuser" in self.shell.execute("whoami")

    def test_pwd(self) -> None:
        output = self.shell.execute("pwd")
        assert "/home/testuser" in output or "/home" in output

    def test_id(self) -> None:
        output = self.shell.execute("id")
        assert "uid=" in output

    def test_ls(self) -> None:
        output = self.shell.execute("ls")
        assert len(output) > 0

    def test_uname(self) -> None:
        output = self.shell.execute("uname -a")
        assert "Linux" in output

    def test_uname_short(self) -> None:
        output = self.shell.execute("uname")
        assert "Linux" in output

    def test_dir_command(self) -> None:
        output = self.shell.execute("dir")
        assert len(output) > 0

    def test_cat_passwd(self) -> None:
        output = self.shell.execute("cat /etc/passwd")
        assert "root" in output

    def test_help(self) -> None:
        output = self.shell.execute("help")
        assert "whoami" in output
        assert "cd" in output
        assert "exit" in output

    def test_exit(self) -> None:
        output = self.shell.execute("exit")
        assert "logout" in output

    def test_quit(self) -> None:
        output = self.shell.execute("quit")
        assert "logout" in output

    def test_unknown_command(self) -> None:
        output = self.shell.execute("foobarbaz")
        assert "not found" in output

    def test_echo(self) -> None:
        assert "hello world" in self.shell.execute("echo hello world")

    def test_cd(self) -> None:
        output = self.shell.execute("cd /tmp")
        assert output is not None

    def test_cd_no_args(self) -> None:
        output = self.shell.execute("cd")
        assert output is not None

    def test_cd_dotdot(self) -> None:
        self.shell.execute("cd ..")
        assert self.shell.cwd != "/home/testuser"

    def test_df(self) -> None:
        output = self.shell.execute("df -h")
        assert "Filesystem" in output or "Size" in output

    def test_free(self) -> None:
        output = self.shell.execute("free -m")
        assert "Mem:" in output or "total" in output

    def test_ps(self) -> None:
        output = self.shell.execute("ps aux")
        assert len(output) > 0

    def test_ifconfig(self) -> None:
        output = self.shell.execute("ifconfig")
        assert "eth0" in output

    def test_ipconfig(self) -> None:
        output = self.shell.execute("ipconfig")
        assert "IP" in output or "IPv4" in output

    def test_hostname(self) -> None:
        assert "honeypot" in self.shell.execute("hostname")

    def test_history(self) -> None:
        self.shell.execute("whoami")
        self.shell.execute("pwd")
        history_output = self.shell.execute("history")
        assert "whoami" in history_output
        assert "pwd" in history_output

    def test_clear(self) -> None:
        output = self.shell.execute("clear")
        assert output is not None

    def test_mkdir(self) -> None:
        output = self.shell.execute("mkdir /tmp/testdir")
        assert self.shell.fs.exists("/tmp/testdir")
        assert output is not None

    def test_touch(self) -> None:
        output = self.shell.execute("touch /tmp/testfile.txt")
        assert self.shell.fs.exists("/tmp/testfile.txt")
        assert output is not None

    def test_rm(self) -> None:
        self.shell.execute("touch /tmp/toremove.txt")
        assert self.shell.fs.exists("/tmp/toremove.txt")
        self.shell.execute("rm /tmp/toremove.txt")
        assert not self.shell.fs.exists("/tmp/toremove.txt")

    def test_cp(self) -> None:
        output = self.shell.execute("cp /etc/passwd /tmp/passwd_copy")
        assert self.shell.fs.exists("/tmp/passwd_copy")
        assert output is not None

    def test_mv(self) -> None:
        self.shell.execute("touch /tmp/mv_source.txt")
        output = self.shell.execute("mv /tmp/mv_source.txt /tmp/mv_dest.txt")
        assert not self.shell.fs.exists("/tmp/mv_source.txt")
        assert self.shell.fs.exists("/tmp/mv_dest.txt")
        assert output is not None

    def test_netstat(self) -> None:
        output = self.shell.execute("netstat -tlnp")
        assert "0.0.0.0:" in output or "LISTEN" in output

    def test_prompt(self) -> None:
        prompt = self.shell.get_prompt()
        assert "testuser" in prompt
        assert "$" in prompt or "#" in prompt

    def test_banner(self) -> None:
        banner = self.shell.get_banner()
        assert "Ubuntu" in banner or "Linux" in banner

    def test_sudo(self) -> None:
        output = self.shell.execute("sudo whoami")
        assert output is not None

    def test_grep(self) -> None:
        output = self.shell.execute("grep root /etc/passwd")
        assert output is not None

    def test_find(self) -> None:
        output = self.shell.execute("find / -name passwd")
        assert output is not None

    def test_head_tail(self) -> None:
        head = self.shell.execute("head /etc/passwd")
        tail = self.shell.execute("tail /etc/passwd")
        assert head is not None
        assert tail is not None

    def test_cal(self) -> None:
        output = self.shell.execute("cal")
        assert len(output) > 0

    def test_date(self) -> None:
        output = self.shell.execute("date")
        assert "202" in output or "20" in output

    def test_wc(self) -> None:
        output = self.shell.execute("wc /etc/passwd")
        assert output is not None

    def test_chmod(self) -> None:
        output = self.shell.execute("chmod 777 /tmp/testfile.txt")
        assert output is not None

    def test_get_session_data(self) -> None:
        self.shell.execute("whoami")
        self.shell.execute("pwd")
        data = self.shell.get_session_data()
        assert "cwd" in data
        assert "command_history" in data
        assert len(data["command_history"]) >= 2

    def test_echo_redirect(self) -> None:
        output = self.shell.execute('echo "test content" > /tmp/redirect_test.txt')
        assert output is not None


class TestHoneypotSSHServer:
    def test_server_interface(self) -> None:
        server = HoneypotSSHServer(session_id="test-session")
        assert server.session_id == "test-session"

    def test_check_channel_request_session(self) -> None:
        server = HoneypotSSHServer(session_id="test")
        result = server.check_channel_request("session", 0)
        assert result == 0  # OPEN_SUCCEEDED

    def test_check_channel_request_other(self) -> None:
        server = HoneypotSSHServer(session_id="test")
        result = server.check_channel_request("exec", 0)
        assert result != 0  # Not allowed

    def test_check_auth_password_always_accepts(self) -> None:
        server = HoneypotSSHServer(session_id="test")
        result = server.check_auth_password("admin", "anything")
        assert result == 0  # AUTH_SUCCESSFUL

    def test_check_auth_publickey_always_accepts(self) -> None:
        server = HoneypotSSHServer(session_id="test")
        from paramiko import RSAKey
        key = RSAKey.generate(2048)
        result = server.check_auth_publickey("root", key)
        assert result == 0

    def test_get_allowed_auths(self) -> None:
        server = HoneypotSSHServer(session_id="test")
        auths = server.get_allowed_auths("admin")
        assert "password" in auths
        assert "publickey" in auths

    def test_check_channel_pty_request(self) -> None:
        server = HoneypotSSHServer(session_id="test")
        result = server.check_channel_pty_request(None, "xterm", 80, 24, 0, 0, b"")
        assert result is True

    def test_check_channel_shell_request(self) -> None:
        server = HoneypotSSHServer(session_id="test")
        result = server.check_channel_shell_request(None)
        assert result is True
        assert server.event.is_set()

    def test_check_channel_exec_request(self) -> None:
        server = HoneypotSSHServer(session_id="test")
        result = server.check_channel_exec_request(None, b"ls")
        assert result is False
