class Vpqn < Formula
  desc "VPQN and AugShell launchers, pre-external-audit"
  homepage "https://github.com/augmentation-ai/VPQN"
  url "https://files.pythonhosted.org/packages/source/v/vpqn/vpqn-0.2.1.tar.gz"
  version "0.2.1"
  sha256 "1669bc8f8c3f0ff207351a8290f20eefd62f2b9ec2dab96778f50942ace2f924"
  license "AGPL-3.0-or-later"

  depends_on "python@3.13"

  def install
    libexec.install "src/vpqn/cli.py"
    python = Formula["python@3.13"].opt_bin/"python3.13"
    (bin/"vpqn").write <<~EOS
      #!/bin/bash
      exec "#{python}" -IB "#{libexec}/cli.py" "$@"
    EOS
    (bin/"augshell").write <<~EOS
      #!/bin/bash
      exec "#{python}" -IB -c 'import runpy,sys; p=sys.argv.pop(1); sys.exit(runpy.run_path(p)["augshell"]())' "#{libexec}/cli.py" "$@"
    EOS
  end

  test do
    assert_match "0.2.1", shell_output("#{bin}/vpqn --wrapper-version")
  end
end
