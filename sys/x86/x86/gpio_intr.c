/*
 * Copyright (c) 2026 ShengYi Hung <aokblast@FreeBSD.org>
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * IRQs for the pins of GPIO controllers; see <x86/gpio_intr.h>.
 *
 * A block of IRQ numbers is reserved at boot, after the MSI block.  An
 * interrupt source is created the first time a pin is mapped and, as
 * with every x86 interrupt source, is never freed.
 */

#include <sys/systm.h>
#include <sys/bus.h>
#include <sys/gpio.h>
#include <sys/interrupt.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/sx.h>
#include <sys/sysctl.h>

#include <machine/atomic.h>
#include <machine/intr_machdep.h>

#include <x86/gpio_intr.h>

struct gpio_intsrc {
	struct intsrc		gi_intsrc;	/* must be first */
	u_int			gi_irq;
	device_t		gi_dev;		/* controller */
	u_int			gi_pin;
	uint32_t		gi_mode;	/* GPIO_INTR_*, or NONE */
	struct gpio_intr_ctlr	*gi_ctlr;	/* NULL while orphaned */
	bool			gi_enabled;	/* has handlers */
	bool			gi_masked;
};

struct gpio_intr_ctlr {
	TAILQ_ENTRY(gpio_intr_ctlr) gc_link;
	device_t		gc_dev;
	const struct gpio_intr_ops *gc_ops;
	u_int			gc_npins;
	struct gpio_intsrc	**gc_pins;	/* by pin; NULL if unmapped */
};

static MALLOC_DEFINE(M_GPIOINTR, "gpio_intr", "GPIO interrupt sources");

static SYSCTL_NODE(_machdep, OID_AUTO, gpio_intr, CTLFLAG_RD | CTLFLAG_MPSAFE,
    0, "GPIO pin interrupts");

static u_int first_gpio_irq;
SYSCTL_UINT(_machdep_gpio_intr, OID_AUTO, first_irq, CTLFLAG_RD,
    &first_gpio_irq, 0, "First IRQ for GPIO pins");

static u_int num_gpio_irqs = 64;
SYSCTL_UINT(_machdep_gpio_intr, OID_AUTO, num_irqs, CTLFLAG_RDTUN,
    &num_gpio_irqs, 0, "Number of IRQs reserved for GPIO pins");

/*
 * gpio_intr_lock protects the controller list, the gc_pins arrays and
 * gpio_isrcs.
 */
static struct sx gpio_intr_lock;
static TAILQ_HEAD(, gpio_intr_ctlr) gpio_ctlrs =
    TAILQ_HEAD_INITIALIZER(gpio_ctlrs);
static struct gpio_intsrc **gpio_isrcs;
static u_int gpio_nisrcs;
static bool gpio_intr_enabled;

static void	gpio_intr_enable_source(struct intsrc *isrc);
static void	gpio_intr_disable_source(struct intsrc *isrc, int eoi);
static void	gpio_intr_eoi_source(struct intsrc *isrc);
static void	gpio_intr_enable_intr(struct intsrc *isrc);
static void	gpio_intr_disable_intr(struct intsrc *isrc);
static int	gpio_intr_vector(struct intsrc *isrc);
static int	gpio_intr_source_pending(struct intsrc *isrc);
static int	gpio_intr_config_intr(struct intsrc *isrc,
		    enum intr_trigger trig, enum intr_polarity pol);
static int	gpio_intr_assign_cpu(struct intsrc *isrc, u_int apic_id);

static struct pic gpio_intr_pic = {
	.pic_enable_source = gpio_intr_enable_source,
	.pic_disable_source = gpio_intr_disable_source,
	.pic_eoi_source = gpio_intr_eoi_source,
	.pic_enable_intr = gpio_intr_enable_intr,
	.pic_disable_intr = gpio_intr_disable_intr,
	.pic_vector = gpio_intr_vector,
	.pic_source_pending = gpio_intr_source_pending,
	.pic_config_intr = gpio_intr_config_intr,
	.pic_assign_cpu = gpio_intr_assign_cpu,
};

/*
 * Reserve the IRQ block for GPIO pins and register the PIC.
 */
static void
gpio_intr_init(void *dummy __unused)
{
	if (num_gpio_irqs == 0)
		return;
	if (num_gpio_irqs > UINT_MAX - num_io_irqs)
		panic("%s: num_gpio_irqs too high", __func__);

	first_gpio_irq = num_io_irqs;
	num_io_irqs += num_gpio_irqs;
	gpio_isrcs = mallocarray(num_gpio_irqs, sizeof(*gpio_isrcs),
	    M_GPIOINTR, M_WAITOK | M_ZERO);
	sx_init(&gpio_intr_lock, "gpio_intr");
	intr_register_pic(&gpio_intr_pic);
	gpio_intr_enabled = true;
}
/*
 * SI_ORDER_FOURTH + 1 orders this after every other IRQ range is sized:
 * the I/O APIC pins, MSI and Xen at SI_ORDER_THIRD, or the ISA IRQs that
 * atpic_init() claims at SI_ORDER_FOURTH when there are no I/O APICs.
 */
SYSINIT(gpio_intr_init, SI_SUB_INTR, SI_ORDER_FOURTH + 1, gpio_intr_init,
    NULL);

static struct gpio_intr_ctlr *
gpio_intr_source_ctlr(struct gpio_intsrc *gi)
{
	return (atomic_load_ptr(&gi->gi_ctlr));
}

static void
gpio_intr_enable_source(struct intsrc *isrc)
{
	struct gpio_intsrc *gi = (struct gpio_intsrc *)isrc;
	struct gpio_intr_ctlr *gc;

	gi->gi_masked = false;
	gc = gpio_intr_source_ctlr(gi);
	if (gc != NULL)
		gc->gc_ops->gio_unmask(gc->gc_dev, gi->gi_pin);
}

static void
gpio_intr_disable_source(struct intsrc *isrc, int eoi)
{
	struct gpio_intsrc *gi = (struct gpio_intsrc *)isrc;
	struct gpio_intr_ctlr *gc;

	gi->gi_masked = true;
	gc = gpio_intr_source_ctlr(gi);
	if (gc == NULL)
		return;
	gc->gc_ops->gio_mask(gc->gc_dev, gi->gi_pin);
	if (eoi == PIC_EOI)
		gc->gc_ops->gio_eoi(gc->gc_dev, gi->gi_pin);
}

static void
gpio_intr_eoi_source(struct intsrc *isrc)
{
	struct gpio_intsrc *gi = (struct gpio_intsrc *)isrc;
	struct gpio_intr_ctlr *gc;

	gc = gpio_intr_source_ctlr(gi);
	if (gc != NULL)
		gc->gc_ops->gio_eoi(gc->gc_dev, gi->gi_pin);
}

static void
gpio_intr_enable_intr(struct intsrc *isrc)
{
	struct gpio_intsrc *gi = (struct gpio_intsrc *)isrc;
	struct gpio_intr_ctlr *gc;

	gi->gi_enabled = true;
	gc = gpio_intr_source_ctlr(gi);
	if (gc != NULL)
		gc->gc_ops->gio_enable(gc->gc_dev, gi->gi_pin);
}

static void
gpio_intr_disable_intr(struct intsrc *isrc)
{
	struct gpio_intsrc *gi = (struct gpio_intsrc *)isrc;
	struct gpio_intr_ctlr *gc;

	gi->gi_enabled = false;
	gc = gpio_intr_source_ctlr(gi);
	if (gc != NULL)
		gc->gc_ops->gio_disable(gc->gc_dev, gi->gi_pin);
}

static int
gpio_intr_vector(struct intsrc *isrc)
{
	return (((struct gpio_intsrc *)isrc)->gi_irq);
}

static int
gpio_intr_source_pending(struct intsrc *isrc)
{
	return (0);
}

static uint32_t
gpio_intr_mode(uint32_t mode, enum intr_trigger trig, enum intr_polarity pol)
{
	bool level, low;

	level = (mode & (GPIO_INTR_LEVEL_LOW | GPIO_INTR_LEVEL_HIGH)) != 0;
	low = (mode & (GPIO_INTR_LEVEL_LOW | GPIO_INTR_EDGE_FALLING)) != 0;
	if (trig == INTR_TRIGGER_LEVEL)
		level = true;
	else if (trig == INTR_TRIGGER_EDGE)
		level = false;
	if (pol == INTR_POLARITY_LOW)
		low = true;
	else if (pol == INTR_POLARITY_HIGH)
		low = false;
	else if (!level && (mode & GPIO_INTR_EDGE_BOTH) != 0)
		return (GPIO_INTR_EDGE_BOTH);

	if (level)
		return (low ? GPIO_INTR_LEVEL_LOW : GPIO_INTR_LEVEL_HIGH);
	return (low ? GPIO_INTR_EDGE_FALLING : GPIO_INTR_EDGE_RISING);
}

static int
gpio_intr_config_intr(struct intsrc *isrc, enum intr_trigger trig,
    enum intr_polarity pol)
{
	struct gpio_intsrc *gi = (struct gpio_intsrc *)isrc;
	struct gpio_intr_ctlr *gc;
	uint32_t mode;
	int error;

	if (trig == INTR_TRIGGER_CONFORM && pol == INTR_POLARITY_CONFORM)
		return (0);
	mode = gpio_intr_mode(gi->gi_mode, trig, pol);
	gc = gpio_intr_source_ctlr(gi);
	if (gc == NULL)
		return (ENXIO);
	error = gc->gc_ops->gio_config(gc->gc_dev, gi->gi_pin, mode);
	if (error == 0)
		gi->gi_mode = mode;
	return (error);
}

static int
gpio_intr_assign_cpu(struct intsrc *isrc, u_int apic_id)
{
	/* The pin interrupts on the CPU of the controller's interrupt. */
	return (EOPNOTSUPP);
}

static struct gpio_intr_ctlr *
gpio_intr_find_ctlr(device_t dev)
{
	struct gpio_intr_ctlr *gc;

	sx_assert(&gpio_intr_lock, SA_LOCKED);
	TAILQ_FOREACH(gc, &gpio_ctlrs, gc_link) {
		if (gc->gc_dev == dev)
			return (gc);
	}
	return (NULL);
}

static void
gpio_intr_program(struct gpio_intr_ctlr *gc, struct gpio_intsrc *gi)
{
	const struct gpio_intr_ops *ops = gc->gc_ops;

	if (gi->gi_mode != GPIO_INTR_NONE)
		(void)ops->gio_config(gc->gc_dev, gi->gi_pin, gi->gi_mode);
	if (!gi->gi_enabled)
		return;
	ops->gio_enable(gc->gc_dev, gi->gi_pin);
	if (!gi->gi_masked)
		ops->gio_unmask(gc->gc_dev, gi->gi_pin);
}

/*
 * Register a GPIO controller with npins pins. Returns NULL if no IRQs are
 * reserved.
 */
struct gpio_intr_ctlr *
gpio_intr_register(device_t dev, u_int npins,
    const struct gpio_intr_ops *ops)
{
	struct gpio_intr_ctlr *gc;
	struct gpio_intsrc *gi;
	u_int i;

	if (!gpio_intr_enabled)
		return (NULL);

	gc = malloc(sizeof(*gc), M_GPIOINTR, M_WAITOK | M_ZERO);
	gc->gc_dev = dev;
	gc->gc_ops = ops;
	gc->gc_npins = npins;
	gc->gc_pins = mallocarray(npins, sizeof(*gc->gc_pins), M_GPIOINTR,
	    M_WAITOK | M_ZERO);

	sx_xlock(&gpio_intr_lock);
	KASSERT(gpio_intr_find_ctlr(dev) == NULL,
	    ("%s: %s registered twice", __func__, device_get_nameunit(dev)));
	// Program all mapped intr belongs to this controller
	for (i = 0; i < gpio_nisrcs; i++) {
		gi = gpio_isrcs[i];
		if (gi->gi_dev != dev || gi->gi_pin >= npins)
			continue;
		gc->gc_pins[gi->gi_pin] = gi;
		atomic_store_ptr(&gi->gi_ctlr, gc);
		gpio_intr_program(gc, gi);
	}
	TAILQ_INSERT_TAIL(&gpio_ctlrs, gc, gc_link);
	sx_xunlock(&gpio_intr_lock);

	return (gc);
}

/*
 * Deregister a controller before it detaches. The handler's device has to
 * release the interrupt first, otherwise, returns EBUSY.
 */
int
gpio_intr_deregister(struct gpio_intr_ctlr *gc)
{
	struct gpio_intsrc *gi;
	u_int pin;

	sx_xlock(&gpio_intr_lock);
	for (pin = 0; pin < gc->gc_npins; pin++) {
		gi = gc->gc_pins[pin];
		if (gi != NULL && gi->gi_enabled) {
			sx_xunlock(&gpio_intr_lock);
			return (EBUSY);
		}
	}
	for (pin = 0; pin < gc->gc_npins; pin++) {
		gi = gc->gc_pins[pin];
		if (gi != NULL)
			atomic_store_ptr(&gi->gi_ctlr, NULL);
	}
	TAILQ_REMOVE(&gpio_ctlrs, gc, gc_link);
	sx_xunlock(&gpio_intr_lock);

	free(gc->gc_pins, M_GPIOINTR);
	free(gc, M_GPIOINTR);
	return (0);
}

/*
 * Run the handlers of a pin. The controller should then mask and clear the
 * interrupt itself.
 */
bool
gpio_intr_dispatch(struct gpio_intr_ctlr *gc, u_int pin)
{
	struct gpio_intsrc *gi;

	if (pin >= gc->gc_npins)
		return (false);
	gi = atomic_load_ptr(&gc->gc_pins[pin]);
	if (gi == NULL)
		return (false);
	intr_execute_handlers(&gi->gi_intsrc, curthread->td_intr_frame);
	return (true);
}

void
gpio_intr_restore(struct gpio_intr_ctlr *gc)
{
	struct gpio_intsrc *gi;
	u_int pin;

	sx_slock(&gpio_intr_lock);
	for (pin = 0; pin < gc->gc_npins; pin++) {
		gi = gc->gc_pins[pin];
		if (gi != NULL)
			gpio_intr_program(gc, gi);
	}
	sx_sunlock(&gpio_intr_lock);
}

int
gpio_intr_map(device_t dev, u_int pin, uint32_t mode, u_int *irqp)
{
	struct gpio_intr_ctlr *gc;
	struct gpio_intsrc *gi;
	int error;

	mode &= GPIO_INTR_MASK;
	if (!gpio_intr_enabled)
		return (ENXIO);

	sx_xlock(&gpio_intr_lock);
	gc = gpio_intr_find_ctlr(dev);
	if (gc == NULL) {
		error = ENXIO;
		goto out;
	}
	if (pin >= gc->gc_npins) {
		error = EINVAL;
		goto out;
	}
	error = gc->gc_ops->gio_config(dev, pin, mode);
	if (error != 0)
		goto out;

	gi = gc->gc_pins[pin];
	if (gi != NULL) {
		if (mode != GPIO_INTR_NONE)
			gi->gi_mode = mode;
		*irqp = gi->gi_irq;
		goto out;
	}

	if (gpio_nisrcs >= num_gpio_irqs) {
		printf("%s: out of IRQs for GPIO pins, raise "
		    "machdep.gpio_intr.num_irqs\n", device_get_nameunit(dev));
		error = ENOSPC;
		goto out;
	}
	gi = malloc(sizeof(*gi), M_GPIOINTR, M_WAITOK | M_ZERO);
	gi->gi_intsrc.is_pic = &gpio_intr_pic;
	gi->gi_irq = first_gpio_irq + gpio_nisrcs;
	gi->gi_dev = dev;
	gi->gi_pin = pin;
	gi->gi_mode = mode;
	gi->gi_masked = true;
	gi->gi_ctlr = gc;
	error = intr_register_source(&gi->gi_intsrc);
	if (error != 0) {
		free(gi, M_GPIOINTR);
		goto out;
	}
	nexus_add_irq(gi->gi_irq);
	gpio_isrcs[gpio_nisrcs++] = gi;
	atomic_store_ptr(&gc->gc_pins[pin], gi);
	*irqp = gi->gi_irq;
	if (bootverbose)
		printf("%s: pin %u is irq %u\n", device_get_nameunit(dev), pin,
		    gi->gi_irq);
out:
	sx_xunlock(&gpio_intr_lock);
	return (error);
}
