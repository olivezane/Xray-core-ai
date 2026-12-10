package geodata

import (
	"context"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/robfig/cron/v3"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/errors"
	commongeodata "github.com/xtls/xray-core/common/geodata"
	"github.com/xtls/xray-core/common/platform/filesystem"
	"github.com/xtls/xray-core/core"
	"github.com/xtls/xray-core/features/routing"
)

type Instance struct {
	assets     []*Asset
	downloader *downloader
	tasker     *cron.Cron

	// ctx and outbound are what the downloader is created from when the
	// instance is wired: it fetches the assets through the dispatcher.
	ctx      context.Context
	outbound string

	mu      sync.Mutex
	running bool
}

func New(ctx context.Context, config *Config) (*Instance, error) {
	if config.Cron == "" {
		return &Instance{}, nil
	}
	if len(config.Assets) > 100 {
		return nil, errors.New("geodata supports at most 100 assets")
	}
	for _, asset := range config.Assets {
		if !strings.EqualFold(filepath.Ext(asset.File), ".dat") {
			return nil, errors.New("geodata asset file extension must be .dat")
		}
		if _, err := filesystem.ResolveAsset(asset.File); err != nil {
			return nil, errors.New("invalid geodata asset file: ", asset.File).Base(err)
		}
	}
	schedule, err := cron.ParseStandard(config.Cron)
	if err != nil {
		return nil, errors.New("invalid geodata cron").Base(err)
	}
	if interval, ok := schedule.(cron.ConstantDelaySchedule); ok && interval.Delay < time.Minute {
		return nil, errors.New("geodata cron interval must be at least 1 minute")
	}

	g := &Instance{
		assets:   config.Assets,
		ctx:      ctx,
		outbound: config.Outbound,
	}

	g.tasker = cron.New(
		cron.WithChain(cron.SkipIfStillRunning(cron.DiscardLogger)),
		cron.WithLogger(cron.DiscardLogger),
	)
	g.tasker.Schedule(schedule, cron.FuncJob(g.execute))
	errors.LogInfo(ctx, "scheduled geodata reload with cron: ", config.Cron)

	return g, nil
}

// Wire implements core.Wirer: assets to download are fetched through the
// dispatcher of the instance.
func (g *Instance) Wire(v *core.Instance) error {
	if len(g.assets) == 0 {
		return nil
	}
	dispatcher, err := core.RequireFeature[routing.Dispatcher](v)
	if err != nil {
		return errors.New("failed to get dispatcher for geodata downloader").Base(err)
	}
	g.downloader = newDownloader(g.ctx, dispatcher, g.outbound)
	return nil
}

func (g *Instance) execute() {
	var err error
	if g.downloader != nil {
		err = g.reloadWithUpdate()
	} else {
		err = reload()
	}
	if err != nil {
		errors.LogErrorInner(context.Background(), err, "scheduled geodata reload failed")
	}
}

func (g *Instance) reloadWithUpdate() error {
	staged, err := g.downloader.download(g.assets)
	if err != nil {
		return err
	}
	defer clean(staged)

	tx, err := swapAll(staged)
	if err != nil {
		return err
	}

	if err := reload(); err != nil {
		errors.LogErrorInner(context.Background(), err, "failed to reload geodata after downloading assets, rolling back")
		rollbackErr := tx.rollback()
		return errors.Combine(err, rollbackErr)
	}

	return tx.commit()
}

func reload() error {
	return errors.Combine(commongeodata.IPReg.Reload(), commongeodata.DomainReg.Reload())
}

func (g *Instance) Type() any {
	return (*Instance)(nil)
}

func (g *Instance) Start() error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if g.running {
		return nil
	}

	if g.tasker != nil {
		g.tasker.Start()
	}

	g.running = true

	return nil
}

func (g *Instance) Close() error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if !g.running {
		return nil
	}

	if g.tasker != nil {
		<-g.tasker.Stop().Done()
	}

	g.running = false

	return nil
}

// ConfigObjects is what this package creates from a configuration, for
// main/distro/all to install: nothing registers itself here, so this is the whole
// surface this package adds to the configuration table.
var ConfigObjects = []common.ConfigObject{
	{
		Config: (*Config)(nil),
		New: func(ctx context.Context, cfg any) (any, error) {
			return New(ctx, cfg.(*Config))
		},
	},
}
