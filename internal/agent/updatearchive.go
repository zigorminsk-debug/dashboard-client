package agent

// Самообновление Linux-агента (1.0.192): релиз публикует
// NetMonitorAgent-linux-<GOARCH>-<версия>.tar.gz (бинарник + install.sh +
// README). Агент скачивает архив (updater.Download сверяет SHA-256 из
// подписанной SHA256SUMS.txt), распаковывает бинарник рядом с работающим
// и подменяет его (updater.ReplaceExecutable переименовывает работающий
// файл в *.old — это работает и на Linux). Дальше Run возвращает
// ErrRestart: systemd (Restart=always) запускает новый бинарник.

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"

	"github.com/zigorminsk-debug/dashboard-client/internal/updater"
)

func linuxAssetName(ver string) string {
	// 1.0.193: бренд в имени файла релиза (копии-алиасы с прежним именем
	// NetMonitorAgent-linux-… остаются в релизе для копий 1.0.192)
	return fmt.Sprintf("ZentrixCSL-Agent-linux-%s-%s.tar.gz", runtime.GOARCH, ver)
}

// applyLinuxUpdate: скачать архив и заменить работающий бинарник.
func applyLinuxUpdate(ctx context.Context, rel *updater.Release, exe string) error {
	dir := filepath.Dir(exe)
	arch := filepath.Join(dir, "netmonitor-agent.update.tar.gz")
	defer os.Remove(arch)
	if err := updater.Download(ctx, rel, linuxAssetName(rel.Version()), arch); err != nil {
		return err
	}
	newBin := filepath.Join(dir, "NetMonitorAgent.new")
	if err := extractAgentBinary(arch, newBin); err != nil {
		os.Remove(newBin)
		return err
	}
	return updater.ReplaceExecutable(newBin)
}

// extractAgentBinary достаёт из tar.gz первый файл с именем NetMonitorAgent
// (на любой глубине) и пишет его с правами 0755.
func extractAgentBinary(arch, dst string) error {
	f, err := os.Open(arch)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("архив обновления не gzip: %v", err)
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return fmt.Errorf("в архиве обновления нет файла NetMonitorAgent")
		}
		if err != nil {
			return fmt.Errorf("архив обновления повреждён: %v", err)
		}
		// audit: распаковываем только обычный файл с ожидаемым именем,
		// путь целиком не используется (symlink/../../ отсекается базой)
		if hdr.Typeflag != tar.TypeReg || filepath.Base(hdr.Name) != "NetMonitorAgent" {
			continue
		}
		out, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			return err
		}
		// бинарник агента заметно меньше 512 МБ — защита от абсурдного размера
		_, err = io.Copy(out, io.LimitReader(tr, 512<<20))
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return fmt.Errorf("распаковка NetMonitorAgent: %v", err)
		}
		return nil
	}
}
